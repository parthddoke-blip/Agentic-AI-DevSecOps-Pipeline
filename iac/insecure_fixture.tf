# TEST-ONLY FIXTURE: INSECURE TERRAFORM CONFIGURATION
# Intentionally contains security misconfigurations for Checkov detection and training.

provider "aws" {
  region = "us-east-1"
}

# Misconfiguration 1: S3 bucket with public ACL enabled
resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "my-insecure-test-bucket-ds-pipeline"
  acl    = "public-read"
}

# Misconfiguration 2: S3 bucket without server-side encryption
resource "aws_s3_bucket_server_side_encryption_configuration" "unencrypted" {
  bucket = aws_s3_bucket.insecure_bucket.id

  # Missing encryption rule intentionally
}

# Misconfiguration 3: Security group allowing inbound traffic from anywhere (0.0.0.0/0) on port 22 (SSH)
resource "aws_security_group" "insecure_sg" {
  name        = "insecure_ssh_sg"
  description = "Security group with open SSH port"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
