data "aws_iam_policy_document" "llave" {
  # checkov:skip=CKV_AWS_109:En la política de una llave KMS, "*" es la propia llave.
  # checkov:skip=CKV_AWS_111:En la política de una llave KMS, "*" es la propia llave.
  # checkov:skip=CKV_AWS_356:En la política de una llave KMS, "*" es la propia llave.
  statement {
    sid       = "AdministracionDeLaCuenta"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.actual.account_id}:root"]
    }
  }

  statement {
    sid       = "RegistrosDeFlujo"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values = [
        "arn:aws:logs:${var.region}:${data.aws_caller_identity.actual.account_id}:log-group:${local.grupo_flujo}"
      ]
    }
  }
}

resource "aws_kms_key" "datos" {
  description             = "Cifra artefactos y registros del laboratorio"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.llave.json
}
