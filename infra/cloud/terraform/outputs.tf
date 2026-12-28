output "ecs_cluster_name" {
  value = aws_ecs_cluster.main.name
}

output "postgres_endpoint" {
  value       = aws_db_instance.postgres.endpoint
  description = "Run numbered migrations (infra/migrations/001..009) and 002_app_role.sh from a private migration task using the master secret."
}

output "redis_primary_endpoint" {
  value = aws_elasticache_replication_group.redis.primary_endpoint_address
}

output "audit_checkpoints_bucket" {
  value       = aws_s3_bucket.audit_checkpoints.bucket
  description = "S3 Object Lock bucket for immutable copies of Ed25519-signed audit checkpoints."
}

output "cloudwatch_log_group" {
  value = aws_cloudwatch_log_group.gateway.name
}

output "worker_cloudwatch_log_group" {
  value = aws_cloudwatch_log_group.worker.name
}
