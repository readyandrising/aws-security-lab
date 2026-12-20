output "rhel9_ami_name" {
  description = "The exact RHEL 9 image the server boots from"
  value       = data.aws_ami.rhel9.name
}

output "rhel9_ami_id" {
  description = "The image ID"
  value       = data.aws_ami.rhel9.id
}

output "instance_id" {
  description = "Connect with: aws ssm start-session --target <this id>"
  value       = aws_instance.lab.id
}