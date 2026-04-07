resource "aws_s3_bucket" "smartdine_data" {
  bucket = "smartdine-order-data-prod"

  tags = {
    Name        = "smartdine-order-data"
    Environment = "production"
    Team        = "platform"
  }
}

resource "aws_s3_bucket_acl" "smartdine_data" {
  bucket = aws_s3_bucket.smartdine_data.id
  acl    = "private"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "smartdine_data" {
  bucket = aws_s3_bucket.smartdine_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "smartdine_data" {
  bucket = aws_s3_bucket.smartdine_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "smartdine_data" {
  bucket = aws_s3_bucket.smartdine_data.id

  versioning_configuration {
    status = "Enabled"
  }
}
