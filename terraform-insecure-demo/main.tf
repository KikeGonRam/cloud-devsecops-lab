# DEMO INSEGURA. Antipatrones que Checkov debe detectar.
# No aprovisiona nada: la precondición "bloqueo" hace fallar cualquier plan.

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "terraform_data" "bloqueo" {
  lifecycle {
    precondition {
      condition     = var.permitir_despliegue
      error_message = "Configuración insegura de demostración: no se despliega."
    }
  }
}

variable "permitir_despliegue" {
  description = "Siempre false. La validación impide cambiarlo."
  type        = bool
  default     = false

  validation {
    condition     = !var.permitir_despliegue
    error_message = "Esta demo nunca se despliega."
  }
}

# IAC-01: bucket público, sin cifrado propio, versiones ni registro.
resource "aws_s3_bucket" "datos" {
  bucket     = "lab-demo-insegura-datos"
  depends_on = [terraform_data.bloqueo]
}

resource "aws_s3_bucket_public_access_block" "datos" {
  bucket                  = aws_s3_bucket.datos.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "datos" {
  bucket = aws_s3_bucket.datos.id
  acl    = "public-read"
}

# IAC-02: SSH abierto a internet y salida sin restricciones.
resource "aws_security_group" "web" {
  name       = "web_server_sg"
  depends_on = [terraform_data.bloqueo]

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# IAC-03: usuario de CI con llave estática y permisos de administrador.
resource "aws_iam_user" "ci" {
  name       = "ci-demo-insegura"
  depends_on = [terraform_data.bloqueo]
}

resource "aws_iam_access_key" "ci" {
  user = aws_iam_user.ci.name
}

resource "aws_iam_user_policy" "ci" {
  name = "administrador"
  user = aws_iam_user.ci.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
