resource "aws_s3_bucket" "reports" {
  bucket = "billing-reports"
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = false  # expect: CONFIG
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "billing" {
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  storage_encrypted   = false  # expect: CONFIG
  publicly_accessible = true  # expect: CONFIG
}

resource "aws_db_instance" "ledger" {
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  storage_encrypted   = true
  publicly_accessible = false
}

resource "aws_kms_key" "signing" {
  description              = "Invoice signing key"
  customer_master_key_spec = "RSA_2048"  # expect: RSA
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  description              = "Data key"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}

resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]  # expect: CONFIG
}

resource "aws_security_group_rule" "https" {
  type        = "ingress"
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]
}

resource "tls_private_key" "deploy" {
  algorithm = "RSA"  # expect: RSA
  rsa_bits  = 4096
}
