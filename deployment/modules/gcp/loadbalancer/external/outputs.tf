output "certificate_manager_dns_records" {
  description = "DNS CNAME records required to complete Certificate Manager DNS authorization for certificate_manager_dns_domains."
  value = {
    for domain, auth in google_certificate_manager_dns_authorization.this : domain => {
      name = auth.dns_resource_record[0].name
      type = auth.dns_resource_record[0].type
      data = auth.dns_resource_record[0].data
    }
  }
}

output "certificate_manager_map_id" {
  description = "Certificate Manager certificate map ID when Certificate Manager is enabled, or null in classic mode."
  value       = one(google_certificate_manager_certificate_map.this[*].id)
}

output "certificate_manager_lb_authorized_hosts" {
  description = "Hostnames using load-balancer-authorized Certificate Manager certificates (not covered by certificate_manager_dns_domains)."
  value       = sort(tolist(local.cm_uncovered_hosts))
}
