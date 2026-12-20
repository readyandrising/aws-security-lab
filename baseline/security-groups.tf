#Zero Inbound Connections; HTTPS Outbound Only

resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_security_group" "instance" {
  name        = "lab-instance-sg"
  description = "No inbound; HTTPS outbound only"
  vpc_id      = aws_vpc.lab.id

  egress {
    description = "HTTPS out for SSM and package updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "lab-instance-sg" }
}