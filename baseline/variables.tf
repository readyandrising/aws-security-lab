variable "aws_region" {
  description = "AWS region for the lab"
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "Private IP address range for the lab network"
  type        = string
  default     = "10.0.0.0/16"
}

variable "instance_type" {
  description = "Server size. t3.small (2 GB RAM) gives the STIG scanner enough memory on RHEL."
  type        = string
  default     = "t3.small"
}
