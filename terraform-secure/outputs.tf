output "rol_despliegue" {
  description = "ARN que usa GitHub Actions en role-to-assume. No es un secreto."
  value       = aws_iam_role.despliegue.arn
}

output "bucket_artefactos" {
  description = "Bucket privado de artefactos."
  value       = aws_s3_bucket.artefactos.id
}
