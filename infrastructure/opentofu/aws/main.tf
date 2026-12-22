# STATUS: deployable-not-run. `tofu validate` was NOT executed (OpenTofu not installed in build environment).
# Creates nothing unless an operator runs `tofu apply` with credentials. Single small instance, no public ingress.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}
variable "region" { type = string }
variable "admin_cidr" {
  type        = string
  description = "Operator /32 allowed to reach SSM/SSH. No 0.0.0.0/0."
  validation {
    condition     = !can(regex("^0\\.0\\.0\\.0/0$", var.admin_cidr))
    error_message = "admin_cidr must not be 0.0.0.0/0."
  }
}
variable "instance_type" {
  type    = string
  default = "t3.small"
}
provider "aws" { region = var.region }
resource "aws_vpc" "lab" {
  cidr_block           = "10.66.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "sentinelforge-lab", Project = "sentinelforge" }
}
resource "aws_subnet" "mgmt" {
  vpc_id     = aws_vpc.lab.id
  cidr_block = "10.66.40.0/24"
  tags       = { Name = "sf-mgmt", Project = "sentinelforge" }
}
resource "aws_security_group" "controlplane" {
  name   = "sf-controlplane"
  vpc_id = aws_vpc.lab.id
  ingress {
    description = "SSH from operator only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  egress {
    description = "HTTPS for package installation"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Project = "sentinelforge" }
}
output "vpc_id" { value = aws_vpc.lab.id }
