resource "aws_security_group" "smartdine_api" {
  name        = "smartdine-api-sg"
  description = "Security group for SmartDine API servers"
  vpc_id      = var.vpc_id

  ingress {
    description = "Allow HTTPS from VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  ingress {
    description = "Allow HTTP from VPC"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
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

variable "vpc_cidr" {
  description = "VPC CIDR block for restricted ingress"
  type        = string
  default     = "10.0.0.0/16"
}
