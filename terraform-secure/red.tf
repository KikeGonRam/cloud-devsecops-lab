# IAC-02 remediado: red privada sin puerta a internet y reglas por origen exacto.

locals {
  grupo_flujo = "/vpc/${var.prefijo}/flujo"
  puerto_app  = 5050
}

resource "aws_vpc" "principal" {
  cidr_block           = var.cidr_vpc
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.prefijo }
}

# El grupo por defecto se queda sin reglas.
resource "aws_default_security_group" "cerrado" {
  vpc_id = aws_vpc.principal.id
}

resource "aws_subnet" "privada" {
  count                   = 2
  vpc_id                  = aws_vpc.principal.id
  cidr_block              = cidrsubnet(var.cidr_vpc, 8, count.index)
  availability_zone       = "${var.region}${["a", "b"][count.index]}"
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.prefijo}-privada-${count.index}" }
}

resource "aws_security_group" "balanceador" {
  # checkov:skip=CKV2_AWS_5:El cómputo queda fuera del laboratorio para no generar costo.
  name        = "${var.prefijo}-balanceador"
  description = "Entrada HTTPS interna"
  vpc_id      = aws_vpc.principal.id
}

resource "aws_security_group" "app" {
  # checkov:skip=CKV2_AWS_5:El cómputo queda fuera del laboratorio para no generar costo.
  name        = "${var.prefijo}-app"
  description = "Aplicacion, accesible solo desde el balanceador"
  vpc_id      = aws_vpc.principal.id
}

resource "aws_vpc_security_group_ingress_rule" "https_interno" {
  security_group_id = aws_security_group.balanceador.id
  description       = "HTTPS desde la red privada"
  cidr_ipv4         = var.cidr_vpc
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "balanceador_a_app" {
  security_group_id            = aws_security_group.balanceador.id
  description                  = "Solo hacia la aplicacion"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = local.puerto_app
  to_port                      = local.puerto_app
}

# Microsegmentación: el origen es un grupo, no un rango de red. No hay SSH.
resource "aws_vpc_security_group_ingress_rule" "app_desde_balanceador" {
  security_group_id            = aws_security_group.app.id
  description                  = "Solo desde el balanceador"
  referenced_security_group_id = aws_security_group.balanceador.id
  ip_protocol                  = "tcp"
  from_port                    = local.puerto_app
  to_port                      = local.puerto_app
}

resource "aws_cloudwatch_log_group" "flujo" {
  name              = local.grupo_flujo
  retention_in_days = 365
  kms_key_id        = aws_kms_key.datos.arn
}

data "aws_iam_policy_document" "confianza_flujo" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.actual.account_id]
    }
  }
}

data "aws_iam_policy_document" "flujo" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["${aws_cloudwatch_log_group.flujo.arn}:*"]
  }
}

resource "aws_iam_role" "flujo" {
  name               = "${var.prefijo}-flujo"
  assume_role_policy = data.aws_iam_policy_document.confianza_flujo.json
}

resource "aws_iam_role_policy" "flujo" {
  name   = "escribir-registros"
  role   = aws_iam_role.flujo.id
  policy = data.aws_iam_policy_document.flujo.json
}

resource "aws_flow_log" "vpc" {
  vpc_id               = aws_vpc.principal.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flujo.arn
  iam_role_arn         = aws_iam_role.flujo.arn
}
