# Pruebas con proveedor simulado: no necesitan cuenta ni credenciales de AWS.

mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/demo" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::demo" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/demo" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:demo" }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
  }
}

run "oidc_limitado_a_un_repositorio_y_entorno" {
  assert {
    condition = anytrue([
      for c in data.aws_iam_policy_document.confianza.statement[0].condition :
      c.test == "StringEquals" && endswith(c.variable, ":sub") &&
      tolist(c.values) == tolist(["repo:KikeGonRam/cloud-devsecops-lab:environment:produccion"])
    ])
    error_message = "La confianza OIDC debe exigir repositorio y entorno exactos."
  }

  assert {
    condition     = aws_iam_role.despliegue.max_session_duration <= 3600
    error_message = "Las credenciales no deben durar más de una hora."
  }
}

run "buckets_cerrados_al_publico" {
  assert {
    condition = length(aws_s3_bucket_public_access_block.privado) == 2 && alltrue([
      for b in aws_s3_bucket_public_access_block.privado :
      b.block_public_acls && b.block_public_policy && b.ignore_public_acls && b.restrict_public_buckets
    ])
    error_message = "Todo bucket debe bloquear el acceso público."
  }
}

run "app_solo_accesible_desde_el_balanceador" {
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.app_desde_balanceador.cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.app_desde_balanceador.from_port == 5050
    )
    error_message = "La app no debe aceptar rangos de red."
  }
}

run "rechaza_comodines_en_el_repositorio" {
  command = plan
  variables { repositorio = "KikeGonRam/*" }
  expect_failures = [var.repositorio]
}

run "rechaza_una_vpc_publica" {
  command = plan
  variables { cidr_vpc = "8.8.0.0/16" }
  expect_failures = [var.cidr_vpc]
}
