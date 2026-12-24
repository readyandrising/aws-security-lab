#Rhel9 AMI for EC2 instance; owned by Red Hat (309956199498). It has DISA and FIPS 140-2 validated cryptography and Available DISA STIGs

data "aws_ami" "rhel9" {
  most_recent = true
  owners      = ["309956199498"]

  filter {
    name   = "name"
    values = ["RHEL-9.*_HVM-*-x86_64-*-Hourly2-GP3"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

#AWS Role following NIST IA-5 (authenticator management) and AC-6 (least privilege).

resource "aws_iam_role" "instance" {
  name = "lab-instance-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Inline policy: the server may WRITE reports into one folder of one bucket.
# It can't read, list or delete anything (NIST AC-6, least privilege).
resource "aws_iam_role_policy" "stig_reports" {
  name = "upload-stig-reports"
  role = aws_iam_role.instance.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:PutObject"
      Resource = "${aws_s3_bucket.data.arn}/stig-reports/*"
    }]
  })
}

resource "aws_iam_instance_profile" "instance" {
  name = "lab-instance-profile"
  role = aws_iam_role.instance.name
}

#EC2 instance
resource "aws_instance" "lab" {
  #checkov:skip=CKV_AWS_88:POAM-001 Public IP for outbound patching without NAT; zero inbound rules, SSM-only access.
  #checkov:skip=CKV_AWS_126:POAM-002 Basic 5-minute monitoring is enough for a lab.

  ami                    = data.aws_ami.rhel9.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.instance.id]
  iam_instance_profile   = aws_iam_instance_profile.instance.name
  ebs_optimized          = true

  associate_public_ip_address = true

  user_data = templatefile("${path.module}/scripts/rhel9-stig-hardened.sh.tftpl", {
    region      = var.aws_region
    data_bucket = aws_s3_bucket.data.id
  })

  user_data_replace_on_change = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 20
  }

  tags = { Name = "lab-rhel9-stig" }

  lifecycle {
    ignore_changes = [ami]
  }

  depends_on = [aws_ebs_encryption_by_default.this, aws_iam_role_policy.stig_reports]
}