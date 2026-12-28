# NEXORA GUARD — AWS Reference Infrastructure (Template Only — NOT Provisioned/Verified)
# Review costs, networking, KMS keys, and IAM least-privilege policies before applying.
# Do NOT commit terraform.tfstate or *.tfvars containing secrets.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

locals {
  name_prefix = "nexora-guard-${var.environment}"
}

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/ecs/${local.name_prefix}-gateway"
  retention_in_days = 90
}

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/ecs/${local.name_prefix}-worker"
  retention_in_days = 90
}

resource "aws_security_group" "gateway" {
  name        = "${local.name_prefix}-gateway-sg"
  description = "Allow HTTPS ALB traffic to NEXORA GUARD gateway on 8080"
  vpc_id      = var.vpc_id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "postgres" {
  name        = "${local.name_prefix}-postgres-sg"
  description = "Allow PostgreSQL 5432 strictly from gateway/worker tasks (and RDS Proxy)"
  vpc_id      = var.vpc_id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.gateway.id]
  }
}

resource "aws_security_group" "redis" {
  name        = "${local.name_prefix}-redis-sg"
  description = "Allow Redis 6379 strictly from gateway/worker tasks"
  vpc_id      = var.vpc_id

  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.gateway.id]
  }
}

resource "aws_db_subnet_group" "postgres" {
  name       = "${local.name_prefix}-pg-subnets"
  subnet_ids = var.private_subnet_ids
}

resource "aws_db_instance" "postgres" {
  identifier                  = "${local.name_prefix}-postgres"
  engine                      = "postgres"
  engine_version              = "16"
  instance_class              = var.db_instance_class
  allocated_storage           = 20
  storage_encrypted           = true
  db_name                     = "nexora"
  username                    = "nexora"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.postgres.name
  vpc_security_group_ids      = [aws_security_group.postgres.id]
  publicly_accessible         = false
  backup_retention_period     = 14
  backup_window               = "03:00-04:00"
  maintenance_window          = "sun:04:30-sun:05:30"
  deletion_protection         = var.environment == "production"
  skip_final_snapshot         = var.environment != "production"
}

# RDS Proxy reference for connection pooling across horizontally scaled gateway replicas.
# Attach the RDS Proxy secret ARN and IAM role before enabling in production.
resource "aws_db_proxy" "postgres" {
  count                  = var.enable_rds_proxy ? 1 : 0
  name                   = "${local.name_prefix}-pg-proxy"
  engine_family          = "POSTGRESQL"
  role_arn               = var.rds_proxy_role_arn
  vpc_subnet_ids         = var.private_subnet_ids
  vpc_security_group_ids = [aws_security_group.postgres.id]
  require_tls            = true

  auth {
    auth_scheme = "SECRETS"
    iam_auth    = "DISABLED"
    secret_arn  = aws_secretsmanager_secret.app_database_url.arn
  }
}

resource "aws_elasticache_subnet_group" "redis" {
  name       = "${local.name_prefix}-redis-subnets"
  subnet_ids = var.private_subnet_ids
}

resource "aws_elasticache_replication_group" "redis" {
  replication_group_id       = "${local.name_prefix}-redis"
  description                = "NEXORA GUARD sliding-window rate limiter & pub/sub"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = var.redis_node_type
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  subnet_group_name          = aws_elasticache_subnet_group.redis.name
  security_group_ids         = [aws_security_group.redis.id]
}

# Immutable S3 Object Lock bucket for external copies of Ed25519-signed audit checkpoints.
resource "aws_s3_bucket" "audit_checkpoints" {
  bucket              = "${local.name_prefix}-audit-checkpoints"
  object_lock_enabled = true
  force_destroy       = false
}

resource "aws_s3_bucket_versioning" "audit_checkpoints" {
  bucket = aws_s3_bucket.audit_checkpoints.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_checkpoints" {
  bucket = aws_s3_bucket.audit_checkpoints.id
  rule {
    default_retention {
      mode = var.audit_object_lock_mode
      days = var.audit_retention_days
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit_checkpoints" {
  bucket                  = aws_s3_bucket.audit_checkpoints.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_checkpoints" {
  bucket = aws_s3_bucket.audit_checkpoints.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_ecs_cluster" "main" {
  name = "${local.name_prefix}-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# Runtime secret placeholders populated manually via AWS Secrets Manager (never in Terraform vars).
resource "aws_secretsmanager_secret" "admin_token_hashes" {
  name = "${local.name_prefix}/admin-token-hashes"
}

resource "aws_secretsmanager_secret" "agent_token_hashes" {
  name = "${local.name_prefix}/agent-token-hashes"
}

resource "aws_secretsmanager_secret" "app_database_url" {
  name = "${local.name_prefix}/app-database-url"
}

resource "aws_secretsmanager_secret" "api_key_pepper" {
  name = "${local.name_prefix}/api-key-pepper"
}

resource "aws_secretsmanager_secret" "credentials_encryption_key" {
  name = "${local.name_prefix}/credentials-encryption-key"
}

resource "aws_secretsmanager_secret" "audit_signing_private_key" {
  name = "${local.name_prefix}/audit-signing-private-key"
}

resource "aws_secretsmanager_secret" "stripe_webhook_secret" {
  name = "${local.name_prefix}/stripe-webhook-secret"
}

# CloudWatch Alarms (attach SNS topic ARN via var.alarm_sns_topic_arn).
resource "aws_cloudwatch_metric_alarm" "gateway_5xx_rate" {
  count               = var.alarm_sns_topic_arn != "" ? 1 : 0
  alarm_name          = "${local.name_prefix}-gateway-5xx"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "HTTPCode_Target_5XX_Count"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Sum"
  threshold           = 5
  alarm_description   = "Gateway 5xx errors exceeded 5 per minute"
  alarm_actions       = [var.alarm_sns_topic_arn]
}

resource "aws_cloudwatch_metric_alarm" "gateway_p95_latency" {
  count               = var.alarm_sns_topic_arn != "" ? 1 : 0
  alarm_name          = "${local.name_prefix}-gateway-p95-latency"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 3
  metric_name         = "TargetResponseTime"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  extended_statistic  = "p95"
  threshold           = 0.5
  alarm_description   = "Gateway p95 latency exceeded 500ms"
  alarm_actions       = [var.alarm_sns_topic_arn]
}

resource "aws_cloudwatch_metric_alarm" "db_connection_saturation" {
  count               = var.alarm_sns_topic_arn != "" ? 1 : 0
  alarm_name          = "${local.name_prefix}-db-connections-high"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "DatabaseConnections"
  namespace           = "AWS/RDS"
  period              = 60
  statistic           = "Maximum"
  threshold           = var.db_connections_alarm_threshold
  alarm_description   = "RDS PostgreSQL connections nearing pool saturation"
  dimensions = {
    DBInstanceIdentifier = aws_db_instance.postgres.id
  }
  alarm_actions = [var.alarm_sns_topic_arn]
}

# Reference ECS autoscaling policy for stateless gateway service (enable after creating aws_ecs_service.gateway).
resource "aws_appautoscaling_target" "gateway" {
  count              = var.enable_ecs_autoscaling ? 1 : 0
  max_capacity       = var.gateway_max_capacity
  min_capacity       = var.gateway_min_capacity
  resource_id        = "service/${aws_ecs_cluster.main.name}/${local.name_prefix}-gateway"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}
