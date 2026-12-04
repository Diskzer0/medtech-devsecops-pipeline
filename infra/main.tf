# Infrastructure for the telemetry service.
# This is never applied in CI -- it exists so the IaC scanner (Checkov) has
# real misconfigurations to catch. PLANTED issues are marked.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}

# PLANTED: no encryption, no versioning, no access logging, no public access block.
resource "aws_s3_bucket" "telemetry_logs" {
  bucket = "medtech-telemetry-logs-demo"
}

# PLANTED: bucket is publicly readable.
resource "aws_s3_bucket_acl" "telemetry_logs" {
  bucket = aws_s3_bucket.telemetry_logs.id
  acl    = "public-read"
}

resource "aws_security_group" "telemetry_api" {
  name        = "telemetry-api-sg"
  description = "Telemetry API"

  # PLANTED: SSH open to the whole internet.
  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "API"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
