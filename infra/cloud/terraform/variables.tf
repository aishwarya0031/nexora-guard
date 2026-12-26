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
