variable "project_id" {
  description = "GCP project ID where the log is hosted."
  type        = string
}

variable "logs" {
  description = "Map of log names to per-log load balancer and backend configurations."
  type = map(object({
    // Region in which the backends are
    region = string
    // origin = [basename].[submission_host_suffix]
    submission_host_suffix = string
    // Backend type: "mig" (default), "dual" (side-by-side MIG + Cloud Run NEG), or "cloudrun".
    backend_type = optional(string, "mig")
    // When backend_type == "dual", routes submission traffic to the Cloud Run NEG backend if true.
    route_to_cloudrun = optional(bool, false)
    // Optional Cloud Run region override (defaults to region) so changing Cloud Run region does not rotate SSL certs.
    cloudrun_region = optional(string)
    // Optional Cloud Run service name override (defaults to the log map key).
    cloudrun_service_name = optional(string)
  }))

  validation {
    condition = alltrue([
      for name, v in var.logs : v.region != "" && v.submission_host_suffix != "" && !startswith(v.submission_host_suffix, ".")
    ])
    error_message = "Both the region and submission_host_suffix must be set for each log. submission_host_suffix must not start with a \".\""
  }

  validation {
    condition = alltrue([
      for name, v in var.logs : contains(["mig", "dual", "cloudrun"], v.backend_type) && (v.backend_type != "mig" || !v.route_to_cloudrun)
    ])
    error_message = "backend_type must be \"mig\", \"dual\", or \"cloudrun\", and route_to_cloudrun cannot be true when backend_type is \"mig\"."
  }

  validation {
    condition = alltrue([
      for name, v in var.logs : v.backend_type == "mig" || (
        length("tesseract-lb-http-backend-${name}-cloudrun-backend") <= 63 &&
        length("${coalesce(v.cloudrun_service_name, name)}-cloudrun-neg") <= 63
      )
    ])
    error_message = "Cloud Run backend service name and Serverless NEG name must each be at most 63 characters."
  }
}

variable "enable_cloud_armor" {
  description = "Whether or not to enable Cloud Armor for the load balancer."
  type        = bool
  default     = false
}

variable "certificate_mode" {
  description = "Certificate management mode: \"classic\" (default, Compute Engine managed SSL certs), \"dual\" (provision Certificate Manager alongside classic certs), or \"certificate_manager\" (Certificate Manager only). Existing deployments must migrate via \"dual\" (attach_certificate_map = false, then true, then \"certificate_manager\") because hashicorp/google 6.50.0 calls setSslCertificates before setCertificateMap."
  type        = string
  default     = "classic"

  validation {
    condition     = contains(["classic", "dual", "certificate_manager"], var.certificate_mode)
    error_message = "certificate_mode must be \"classic\", \"dual\", or \"certificate_manager\"."
  }
}

variable "attach_certificate_map" {
  description = "When certificate_mode == \"dual\", attaches the Certificate Manager certificate map to the HTTPS proxy if true. For zero-downtime cutover, verify DNS-authorized certs are ACTIVE and certificate_manager_lb_authorized_hosts is empty first (LB-authorized certs only provision after attachment)."
  type        = bool
  default     = false
}

variable "certificate_manager_dns_domains" {
  description = "Parent domains authorized via Certificate Manager DNS authorization, each receiving a wildcard certificate covering the domain and *.domain. Uncovered hostnames fall back to load-balancer-authorized per-host certificates."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for d in var.certificate_manager_dns_domains :
      can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", d))
    ])
    error_message = "Each entry in certificate_manager_dns_domains must be a lowercase non-wildcard FQDN."
  }
}
