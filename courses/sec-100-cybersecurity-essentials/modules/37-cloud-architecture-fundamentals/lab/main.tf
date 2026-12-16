# main.tf -- HUMAN-READABLE mirror of infra.json (Terraform-style HCL).
#
# This is the SAME design as infra.json, written the way you would actually see
# it in a Terraform pull request. It is here for the review exercise; the
# checker (check.py) reads infra.json, not this file. The two are kept in sync.
#
# Northwind Retail - 'storefront' VPC. CONTAINS DELIBERATE MISCONFIGURATIONS.

provider "aws" {
  region = "us-east-1"
}

resource "aws_vpc" "storefront" {
  cidr_block = "10.0.0.0/16"
  tags       = { Name = "storefront-vpc" }
}

# --- Subnets: two public, two private (app) -----------------------------------
resource "aws_subnet" "public_a" {
  vpc_id                  = aws_vpc.storefront.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = true # public subnet
}
resource "aws_subnet" "public_b" {
  vpc_id                  = aws_vpc.storefront.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = "us-east-1b"
  map_public_ip_on_launch = true # public subnet
}
resource "aws_subnet" "app_a" {
  vpc_id            = aws_vpc.storefront.id
  cidr_block        = "10.0.11.0/24"
  availability_zone = "us-east-1a" # private
}
resource "aws_subnet" "app_b" {
  vpc_id            = aws_vpc.storefront.id
  cidr_block        = "10.0.12.0/24"
  availability_zone = "us-east-1b" # private
}

# --- Security groups ----------------------------------------------------------
resource "aws_security_group" "lb" {
  name   = "lb-sg"
  vpc_id = aws_vpc.storefront.id
  ingress { from_port = 443, to_port = 443, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }
  ingress { from_port = 80,  to_port = 80,  protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }
}

resource "aws_security_group" "web" {
  name   = "web-sg"
  vpc_id = aws_vpc.storefront.id
  # app traffic from the load balancer only -- good
  ingress { from_port = 443, to_port = 443, protocol = "tcp", security_groups = [aws_security_group.lb.id] }
  # SSH open to the entire internet -- !!! review this
  ingress { from_port = 22,  to_port = 22,  protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }
}

resource "aws_security_group" "db" {
  name   = "db-sg"
  vpc_id = aws_vpc.storefront.id
  # database port open to the entire internet -- !!! review this
  ingress { from_port = 5432, to_port = 5432, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }
}

# --- Load balancer (public) ---------------------------------------------------
resource "aws_lb" "storefront" {
  name               = "storefront-lb"
  internal           = false
  subnets            = [aws_subnet.public_a.id]
  security_groups    = [aws_security_group.lb.id]
}

# --- App servers (private subnets) --------------------------------------------
resource "aws_instance" "web_1" {
  subnet_id              = aws_subnet.app_a.id
  vpc_security_group_ids = [aws_security_group.web.id]
  instance_type          = "t3.small"
}
resource "aws_instance" "web_2" {
  subnet_id              = aws_subnet.app_b.id
  vpc_security_group_ids = [aws_security_group.web.id]
  instance_type          = "t3.small"
}

# --- Database -----------------------------------------------------------------
resource "aws_db_instance" "app_db" {
  engine                 = "postgres"
  # placed in a PUBLIC subnet and reachable from the internet -- !!! review this
  db_subnet_group_name   = "public-a"
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = true
  storage_encrypted      = false # !!! review this
}

# --- Object storage -----------------------------------------------------------
resource "aws_s3_bucket" "assets" {
  bucket = "northwind-storefront-assets"
  # no server-side encryption and no public-access block -- !!! review this
}

# --- IAM role for the app servers ---------------------------------------------
resource "aws_iam_role_policy" "app" {
  name = "app-role"
  # wildcard admin -- !!! review this
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "DoEverything", Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# --- Logging ------------------------------------------------------------------
# NOTE: no aws_cloudtrail resource is defined -- audit logging is OFF. Review this.
