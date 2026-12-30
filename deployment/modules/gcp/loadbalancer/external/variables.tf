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
    // Optional monitoring hostname served via a Cloud CDN-backed GCS backend bucket (/checkpoint, /tile/*, /issuer/*).
    monitoring_host = optional(string)
    // Optional GCS bucket name override if the bucket is not named [basename].[submission_host_suffix].
    bucket_name = optional(string)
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

  validation {
    condition = alltrue([
      for name, v in var.logs : v.monitoring_host == null || (
        can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", v.monitoring_host)) &&
        !contains([for n, l in var.logs : "${n}.${l.submission_host_suffix}"], v.monitoring_host) &&
        // Compute Engine names cap at 63 chars; +8 is random_id.monitoring_suffix (4 bytes, hex-encoded).
        length("${name}-bucket-backend") <= 63 &&
        length("${name}-monitoring-path-matcher") <= 63 &&
        length("${name}-mon-cert-") + 8 <= 63
      )
      ]) && (
      length([for v in var.logs : v.monitoring_host if v.monitoring_host != null]) ==
      length(distinct([for v in var.logs : v.monitoring_host if v.monitoring_host != null]))
    )
    error_message = "Each monitoring_host must be a unique lowercase FQDN distinct from all submission hostnames, and derived resource names must be at most 63 characters."
  }
}

variable "enable_cloud_armor" {
  description = "Whether or not to enable Cloud Armor for the load balancer."
  type        = bool
  default     = false
}
