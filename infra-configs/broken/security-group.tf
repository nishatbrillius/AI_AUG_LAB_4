resource "aws_security_group" "smartdine_api" {
  name        = "smartdine-api-sg"
  description = "Security group for SmartDine API servers"
  vpc_id      = var.vpc_id

  ingress {
    description = "Allow all traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "smartdine-api-sg"
    Environment = "production"
    Team        = "platform"
  }
}

variable "vpc_id" {
  description = "VPC ID for the security group"
  type        = string
  default     = "vpc-0abc123def456"
}
