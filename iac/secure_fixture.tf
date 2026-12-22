# TEST-ONLY FIXTURE: SECURE TERRAFORM CONFIGURATION
# Remediated version complying with Checkov security benchmarks.

provider "aws" {
  region = "us-east-1"
}

# Remediation 1: S3 bucket with private ACL and public access block
resource "aws_s3_bucket" "secure_bucket" {
  bucket = "my-secure-test-bucket-ds-pipeline"
}

resource "aws_s3_bucket_ownership_controls" "secure_bucket_ownership" {
  bucket = aws_s3_bucket.secure_bucket.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "secure_bucket_block" {
  bucket                  = aws_s3_bucket.secure_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Remediation 2: S3 bucket with AES256 server-side encryption enabled
resource "aws_s3_bucket_server_side_encryption_configuration" "encrypted" {
  bucket = aws_s3_bucket.secure_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Remediation 3: Security group restricting SSH access to trusted CIDR
resource "aws_security_group" "secure_sg" {
  name        = "secure_ssh_sg"
  description = "Security group with restricted SSH access"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["192.168.1.0/24"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
