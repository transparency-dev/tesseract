terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "6.50.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0" # Or a version compatible with your project
    }
  }

  backend "gcs" {}
}

locals {
  mig_logs = {
    for name, v in var.logs : name => v if contains(["mig", "dual"], v.backend_type)
  }
  cloudrun_logs = {
    for name, v in var.logs : name => v if contains(["dual", "cloudrun"], v.backend_type)
  }

  create_classic_certs    = contains(["classic", "dual"], var.certificate_mode)
  create_cert_manager     = contains(["dual", "certificate_manager"], var.certificate_mode)
  attach_cert_manager_map = var.certificate_mode == "certificate_manager" || (var.certificate_mode == "dual" && var.attach_certificate_map)
  cm_dns_domains          = local.create_cert_manager ? var.certificate_manager_dns_domains : toset([])

  // Includes submission_host_suffix apex to match classic log_certs coverage.
  cm_all_hosts = local.create_cert_manager ? toset(distinct(concat(
    [for _, v in var.logs : v.submission_host_suffix],
    [for name, v in var.logs : "${name}.${v.submission_host_suffix}"],
  ))) : toset([])

  // Wildcard *.d only matches single-label subdomains (not a.b.d); uncovered hosts fall back to LB auth.
  cm_uncovered_hosts = toset([
    for host in local.cm_all_hosts : host if !anytrue([
      for d in local.cm_dns_domains :
      host == d || (endswith(host, ".${d}") && length(split(".", trimsuffix(host, ".${d}"))) == 1)
    ])
  ])

  // Certificate Manager names forbid dots and cap at 64 chars (<=5-char prefix + <=48 + "-" + 8-char hash <= 62).
  cm_dns_domain_slugs = {
    for d in local.cm_dns_domains :
    d => "${trim(substr(replace(d, "/[^a-z0-9-]/", "-"), 0, 48), "-")}-${substr(sha256(d), 0, 8)}"
  }
  cm_host_slugs = {
    for h in local.cm_uncovered_hosts :
    h => "${trim(substr(replace(lower(h), "/[^a-z0-9-]/", "-"), 0, 48), "-")}-${substr(sha256(lower(h)), 0, 8)}"
  }

  // Sorted so the PRIMARY fallback entry picks a deterministic cert across applies.
  cm_all_cert_ids = concat(
    [for d in sort(tolist(local.cm_dns_domains)) : google_certificate_manager_certificate.wildcard_certs[d].id],
    [for h in sort(tolist(local.cm_uncovered_hosts)) : google_certificate_manager_certificate.host_certs[h].id],
  )
}

module "gce-lb-http" {
  source                = "terraform-google-modules/lb-http/google"
  version               = "~> 12.0"
  name                  = "tesseract-lb-http"
  project               = var.project_id
  load_balancing_scheme = "EXTERNAL"
  ssl                   = true
  // Use a single certificate per domain in classic mode, or a Certificate Manager map.
  // Do not use `managed_ssl_certificate_domains`, updating the certificate leads to downtime.
  ssl_certificates = [for cert in google_compute_managed_ssl_certificate.log_certs : cert.id]
  // lb-http prepends //certificatemanager.googleapis.com/. In dual mode both coexist; the map takes precedence.
  certificate_map = local.attach_cert_manager_map ? google_certificate_manager_certificate_map.this[0].id : null


  // Firewalls are defined externally.
  firewall_networks = []

  create_url_map = false
  url_map        = google_compute_url_map.url_map.id

  // Use the Cloud Armor policy, if it's enabled.
  security_policy = one(module.cloud_armor[*].policy.self_link)

  backends = { for name, v in local.mig_logs :
    "${name}-backend" => {
      protocol    = "HTTP"
      port        = 80
      port_name   = "http"
      timeout_sec = 10
      // TODO(phbnf): Come back to this.
      enable_cdn = false

      health_check = {
        request_path = "/healthz"
        response     = "ok"
        port         = 80
        logging      = true
      }

      // TODO(phbnf): Probabaly a bit too much, but safer to start with.
      log_config = {
        enable      = true
        sample_rate = 1.0
      }

      groups = [
        {
          // A Backend group must have beed deployed independently at this URI.
          group          = "projects/${var.project_id}/regions/${v.region}/instanceGroups/${name}-instance-group-manager"
          balancing_mode = "RATE"
          // Based on the most recent load tests /docs/performance.md
          // Caution:
          //  - The target maximum RPS/QPS can be exceeded if all backends are at or above capacity. 
          //  - Traffic could be routed to instances without going through this load balancer.
          max_rate_per_instance = 1000
        },
      ]

      iap_config = {
        enable = false
      }

    }
  }
}

resource "google_compute_region_network_endpoint_group" "cloudrun_negs" {
  for_each = local.cloudrun_logs

  name                  = "${coalesce(each.value.cloudrun_service_name, each.key)}-cloudrun-neg"
  project               = var.project_id
  region                = coalesce(each.value.cloudrun_region, each.value.region)
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = coalesce(each.value.cloudrun_service_name, each.key)
  }

  depends_on = [google_cloud_run_v2_service_iam_member.cloudrun_public_invoker]

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_compute_backend_service" "cloudrun_backends" {
  for_each = local.cloudrun_logs

  name                  = "tesseract-lb-http-backend-${each.key}-cloudrun-backend"
  project               = var.project_id
  protocol              = "HTTP"
  load_balancing_scheme = "EXTERNAL"
  security_policy       = one(module.cloud_armor[*].policy.self_link)

  log_config {
    enable      = true
    sample_rate = 1.0
  }

  backend {
    group = google_compute_region_network_endpoint_group.cloudrun_negs[each.key].id
  }

  // Ensures url_map updates before backend deletion on for_each key removal (fixed name still cannot ForceNew replace in place).
  lifecycle {
    create_before_destroy = true
  }
}

// Requires Cloud Run ingress = internal-and-cloud-load-balancing (so *.run.app cannot bypass Cloud Armor)
// and that the target Cloud Run service already exists before applying.
resource "google_cloud_run_v2_service_iam_member" "cloudrun_public_invoker" {
  for_each = local.cloudrun_logs

  project  = var.project_id
  location = coalesce(each.value.cloudrun_region, each.value.region)
  name     = coalesce(each.value.cloudrun_service_name, each.key)
  role     = "roles/run.invoker"
  member   = "allUsers"

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_compute_url_map" "url_map" {
  name        = "tesseract-url-map"
  description = "URL map of static-ct-staging logs"

  default_url_redirect {
    host_redirect          = "transparency.dev"
    path_redirect          = "/"
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = true
  }

  dynamic "host_rule" {
    for_each = var.logs
    iterator = log
    content {
      hosts        = ["${log.key}.${log.value.submission_host_suffix}"]
      path_matcher = "${log.key}-path-matcher"
    }
  }

  dynamic "path_matcher" {
    for_each = var.logs
    iterator = log

    content {
      name = "${log.key}-path-matcher"

      // TODO(phboneff): point at json once we have it
      default_url_redirect {
        host_redirect          = "transparency.dev"
        path_redirect          = "/"
        https_redirect         = true
        redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
        strip_query            = true
      }

      path_rule {
        paths = [
          "/ct/v1/add-pre-chain",
          "/ct/v1/add-chain",
          "/ct/v1/get-roots",
        ]
        service = (
          log.value.backend_type == "cloudrun" || (log.value.backend_type == "dual" && log.value.route_to_cloudrun)
          ? google_compute_backend_service.cloudrun_backends[log.key].self_link
          : module.gce-lb-http.backend_services["${log.key}-backend"].self_link
        )
      }
    }
  }

  // Preconditions rather than variable validation so cross-variable checks work on Terraform < 1.9.
  lifecycle {
    precondition {
      condition     = var.certificate_mode != "classic" || !var.attach_certificate_map
      error_message = "attach_certificate_map cannot be true when certificate_mode is \"classic\"."
    }

    precondition {
      condition     = var.certificate_mode != "classic" || length(var.certificate_manager_dns_domains) == 0
      error_message = "certificate_manager_dns_domains can only be set when certificate_mode is \"dual\" or \"certificate_manager\"."
    }

    precondition {
      condition     = var.certificate_mode == "certificate_manager" || length(var.logs) <= 15
      error_message = "Classic TargetHttpsProxy supports at most 15 SSL certificates; migrate to certificate_mode = \"certificate_manager\" when exceeding 15 certificates."
    }
  }
}

module "cloud_armor" {
  source  = "GoogleCloudPlatform/cloud-armor/google"
  version = "~> 6.0"

  count                                = var.enable_cloud_armor ? 1 : 0
  project_id                           = var.project_id
  name                                 = "tesseract-security-policy"
  description                          = "TesseraCT LB Security Policy"
  default_rule_action                  = "allow"
  type                                 = "CLOUD_ARMOR"
  layer_7_ddos_defense_enable          = true
  layer_7_ddos_defense_rule_visibility = "STANDARD"
}

resource "random_id" "suffix" {
  for_each    = local.create_classic_certs ? var.logs : {}
  byte_length = 4

  // Keep exact keys (including region for Cloud Run logs) to avoid rotating managed SSL certificates.
  keepers = {
    logs = jsonencode({
      region                 = each.value.region
      submission_host_suffix = each.value.submission_host_suffix
    })
  }
}

resource "google_compute_managed_ssl_certificate" "log_certs" {
  for_each = local.create_classic_certs ? var.logs : {}

  name = "${each.key}-cert-${random_id.suffix[each.key].hex}"

  lifecycle {
    create_before_destroy = true
  }

  managed {
    domains = [
      each.value.submission_host_suffix,
      "${each.key}.${each.value.submission_host_suffix}"
    ]
  }
}

resource "google_certificate_manager_dns_authorization" "this" {
  for_each = local.cm_dns_domains

  name     = "dns-${local.cm_dns_domain_slugs[each.key]}"
  project  = var.project_id
  location = "global"
  // Project-scoped _acme-challenge_<hash> CNAME avoids collisions across projects sharing a DNS zone.
  type        = "PER_PROJECT_RECORD"
  domain      = each.key
  description = "DNS authorization for ${each.key} and *.${each.key}"

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_certificate_manager_certificate" "wildcard_certs" {
  for_each = local.cm_dns_domains

  name        = "wc-${local.cm_dns_domain_slugs[each.key]}"
  project     = var.project_id
  description = "Wildcard certificate for ${each.key}"
  scope       = "DEFAULT"

  managed {
    domains = [
      each.key,
      "*.${each.key}",
    ]
    dns_authorizations = [
      google_certificate_manager_dns_authorization.this[each.key].id,
    ]
  }

  lifecycle {
    create_before_destroy = true
  }
}

// Omitting dns_authorizations uses LB auth, which only provisions after the map is attached to the proxy.
resource "google_certificate_manager_certificate" "host_certs" {
  for_each = local.cm_uncovered_hosts

  name        = "host-${local.cm_host_slugs[each.key]}"
  project     = var.project_id
  description = "Certificate for ${each.key}"
  scope       = "DEFAULT"

  managed {
    domains = [each.key]
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_certificate_manager_certificate_map" "this" {
  count = local.create_cert_manager ? 1 : 0

  name        = "tesseract-cert-map"
  project     = var.project_id
  description = "Certificate map for TesseraCT external load balancer"

  // Detach from the HTTPS proxy before deleting the map when disabling Certificate Manager.
  lifecycle {
    create_before_destroy = true
  }
}

// Certificate Manager requires separate map entries for the apex (d) and wildcard (*.d).
resource "google_certificate_manager_certificate_map_entry" "wildcard_apex" {
  for_each = local.cm_dns_domains

  name         = "apex-${local.cm_dns_domain_slugs[each.key]}"
  project      = var.project_id
  map          = google_certificate_manager_certificate_map.this[0].name
  hostname     = each.key
  certificates = [google_certificate_manager_certificate.wildcard_certs[each.key].id]
}

resource "google_certificate_manager_certificate_map_entry" "wildcard" {
  for_each = local.cm_dns_domains

  name         = "wild-${local.cm_dns_domain_slugs[each.key]}"
  project      = var.project_id
  map          = google_certificate_manager_certificate_map.this[0].name
  hostname     = "*.${each.key}"
  certificates = [google_certificate_manager_certificate.wildcard_certs[each.key].id]
}

resource "google_certificate_manager_certificate_map_entry" "hosts" {
  for_each = local.cm_uncovered_hosts

  name         = "he-${local.cm_host_slugs[each.key]}"
  project      = var.project_id
  map          = google_certificate_manager_certificate_map.this[0].name
  hostname     = each.key
  certificates = [google_certificate_manager_certificate.host_certs[each.key].id]
}

// Fallback cert served when a client sends no SNI or an unmatched hostname.
resource "google_certificate_manager_certificate_map_entry" "primary" {
  count = local.create_cert_manager && length(local.cm_all_cert_ids) > 0 ? 1 : 0

  name         = "primary"
  project      = var.project_id
  map          = google_certificate_manager_certificate_map.this[0].name
  matcher      = "PRIMARY"
  certificates = [local.cm_all_cert_ids[0]]
}
