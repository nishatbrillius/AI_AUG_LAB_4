resource "aws_s3_bucket" "smartdine_data" {
  bucket = "smartdine-order-data-prod"
  acl    = "public-read"

  tags = {
    Name        = "smartdine-order-data"
    Environment = "production"
    Team        = "platform"
  }
}

resource "aws_s3_bucket_versioning" "smartdine_data" {
  bucket = aws_s3_bucket.smartdine_data.id

  versioning_configuration {
    status = "Enabled"
  }
}
