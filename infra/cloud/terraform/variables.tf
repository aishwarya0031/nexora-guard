variable "aws_region" {
  description = "AWS region for NEXORA GUARD deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment label (e.g. staging, production)"
  type        = string
  default     = "staging"
}

variable "vpc_id" {
  description = "Existing VPC ID for ECS, RDS, ElastiCache, and ALB"
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for ECS tasks, RDS PostgreSQL, and ElastiCache Redis"
  type        = list(string)
}

variable "gateway_image" {
  description = "ECR image URI with immutable digest or release tag for the gateway container"
  type        = string
}

variable "dashboard_allowed_origin" {
  description = "Exact HTTPS origin of the deployed administrator dashboard"
  type        = string
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class"
  type        = string
  default     = "db.t4g.micro"
}

variable "redis_node_type" {
  description = "ElastiCache Redis node type"
  type        = string
  default     = "cache.t4g.micro"
}

variable "enable_rds_proxy" {
  description = "Provision AWS RDS Proxy for PostgreSQL connection pooling"
  type        = bool
  default     = false
}

variable "rds_proxy_role_arn" {
  description = "IAM role ARN allowing RDS Proxy to read Secrets Manager DB credentials"
  type        = string
  default     = ""
}

variable "audit_object_lock_mode" {
  description = "S3 Object Lock mode for audit checkpoints (GOVERNANCE or COMPLIANCE)"
  type        = string
  default     = "GOVERNANCE"
}

variable "audit_retention_days" {
  description = "Minimum retention days for S3 Object Lock audit checkpoints"
  type        = number
  default     = 365
}

variable "alarm_sns_topic_arn" {
  description = "SNS topic ARN for CloudWatch alarms (empty disables alarm resources)"
  type        = string
  default     = ""
}

variable "db_connections_alarm_threshold" {
  description = "RDS connection count threshold for saturation alarm"
  type        = number
  default     = 80
}

variable "enable_ecs_autoscaling" {
  description = "Enable ECS Application Auto Scaling target for stateless gateway replicas"
  type        = bool
  default     = false
}

variable "gateway_min_capacity" {
  type    = number
  default = 2
}

variable "gateway_max_capacity" {
  type    = number
  default = 10
}
