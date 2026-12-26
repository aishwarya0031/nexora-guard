output "ecs_cluster_name" {
  value = aws_ecs_cluster.main.name
}

output "postgres_endpoint" {
  value       = aws_db_instance.postgres.endpoint
  description = "Run 001_init.sql, 002_app_role.sh, and 003_agents_and_policies.sql from a bastion/migration job using the master secret."
}

output "redis_primary_endpoint" {
  value = aws_elasticache_replication_group.redis.primary_endpoint_address
}

output "cloudwatch_log_group" {
  value = aws_cloudwatch_log_group.gateway.name
}
