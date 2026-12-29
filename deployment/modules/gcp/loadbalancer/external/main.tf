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
  monitoring_logs = {
    for name, v in var.logs : name => v if v.monitoring_host != null
  }
}

module "gce-lb-http" {
  source                = "terraform-google-modules/lb-http/google"
  version               = "~> 12.0"
  name                  = "tesseract-lb-http"
  project               = var.project_id
  load_balancing_scheme = "EXTERNAL"
  ssl                   = true
  // Use a single certificate per domain.
  // Do not use `managed_ssl_certificate_domains`, updating the certificate leads to downtime.
  ssl_certificates = concat(
    [for cert in google_compute_managed_ssl_certificate.log_certs : cert.id],
    [for cert in google_compute_managed_ssl_certificate.monitoring_certs : cert.id],
  )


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

// LB wrapper pointing at the existing GCS bucket; creating/destroying it does not touch the bucket or its objects.
resource "google_compute_backend_bucket" "log_buckets" {
  for_each = local.monitoring_logs

  name        = "${each.key}-bucket-backend"
  project     = var.project_id
  description = "Backend bucket for ${each.key} monitoring endpoints"
  bucket_name = coalesce(each.value.bucket_name, "${each.key}.${each.value.submission_host_suffix}")
  enable_cdn  = true

  cdn_policy {
    cache_mode = "USE_ORIGIN_HEADERS"
    // Explicit because hashicorp/google 6.50.0 otherwise sends false, overriding GCP's default of true.
    request_coalescing = true
  }

  // Ensures url_map updates before backend deletion on opt-out, avoiding resourceInUseByAnotherResource.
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

  dynamic "host_rule" {
    for_each = local.monitoring_logs
    iterator = log
    content {
      hosts        = [log.value.monitoring_host]
      path_matcher = "${log.key}-monitoring-path-matcher"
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

  dynamic "path_matcher" {
    for_each = local.monitoring_logs
    iterator = log

    content {
      name = "${log.key}-monitoring-path-matcher"

      // path_matcher requires a default action; matches the submission path_matcher above.
      default_url_redirect {
        host_redirect          = "transparency.dev"
        path_redirect          = "/"
        https_redirect         = true
        redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
        strip_query            = true
      }

      path_rule {
        paths = [
          "/checkpoint",
          "/tile/*",
          "/issuer/*",
        ]
        service = google_compute_backend_bucket.log_buckets[log.key].self_link
      }
    }
  }

  // Precondition rather than variable validation so it can reference local.monitoring_logs on Terraform < 1.9.
  lifecycle {
    precondition {
      condition     = length(var.logs) + length(local.monitoring_logs) <= 15
      error_message = "Classic TargetHttpsProxy supports at most 15 SSL certificates (submission + monitoring)."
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
  for_each    = var.logs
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
  for_each = var.logs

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

// Managed cert domains are immutable, so create_before_destroy needs a new name when monitoring_host changes.
resource "random_id" "monitoring_suffix" {
  for_each    = local.monitoring_logs
  byte_length = 4

  keepers = {
    monitoring_host = each.value.monitoring_host
  }
}

// Kept separate from log_certs so adding/renaming monitoring_host never replaces the active submission cert.
resource "google_compute_managed_ssl_certificate" "monitoring_certs" {
  for_each = local.monitoring_logs

  name    = "${each.key}-mon-cert-${random_id.monitoring_suffix[each.key].hex}"
  project = var.project_id

  lifecycle {
    create_before_destroy = true
  }

  managed {
    domains = [each.value.monitoring_host]
  }
}
