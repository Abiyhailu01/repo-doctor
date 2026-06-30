# Test Terraform fixture — intentionally misconfigured for scanner testing

resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "my-test-bucket"
  # CKV_AWS_18: No access logging enabled
  # CKV_AWS_52: No MFA delete
}

resource "aws_security_group" "wide_open" {
  name = "wide-open-sg"
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]   # CKV_AWS_23: unrestricted ingress
  }
}

resource "aws_db_instance" "db" {
  identifier        = "test-db"
  engine            = "mysql"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  publicly_accessible = true       # CKV_AWS_17: DB publicly accessible
  storage_encrypted   = false      # CKV_AWS_16: Not encrypted at rest
  skip_final_snapshot = true
  username = "admin"
  password = "plaintext_password"  # CKV_AWS_17 + SIC
}
