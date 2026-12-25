# IAC-03 remediado: GitHub Actions cambia su token OIDC por credenciales temporales.
# No existe ninguna llave de acceso que guardar, rotar o filtrar.

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "confianza" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Igualdad exacta: un repositorio y un entorno, sin comodines.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.repositorio}:environment:${var.entorno}"]
    }
  }
}

resource "aws_iam_role" "despliegue" {
  name                 = "${var.prefijo}-despliegue"
  description          = "Despliegue desde GitHub Actions por OIDC"
  assume_role_policy   = data.aws_iam_policy_document.confianza.json
  max_session_duration = 3600
}

# Mínimo privilegio: publicar artefactos en un único bucket y usar su llave.
data "aws_iam_policy_document" "despliegue" {
  statement {
    sid       = "ListarArtefactos"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.artefactos.arn]
  }

  statement {
    sid       = "PublicarArtefactos"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.artefactos.arn}/publicados/*"]
  }

  statement {
    sid       = "CifrarArtefactos"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.datos.arn]
  }
}

resource "aws_iam_role_policy" "despliegue" {
  name   = "publicar-artefactos"
  role   = aws_iam_role.despliegue.id
  policy = data.aws_iam_policy_document.despliegue.json
}
