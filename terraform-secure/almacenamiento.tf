# IAC-01 remediado: bucket privado, cifrado, versionado y con registro de accesos.

locals {
  buckets = {
    artefactos = aws_s3_bucket.artefactos
    registros  = aws_s3_bucket.registros
  }
}

resource "aws_s3_bucket" "artefactos" {
  # checkov:skip=CKV_AWS_144:Un laboratorio no necesita réplica en otra región.
  # checkov:skip=CKV2_AWS_62:Ningún proceso consume eventos de este bucket.
  bucket_prefix = "${var.prefijo}-artefactos-"
}

resource "aws_s3_bucket" "registros" {
  # checkov:skip=CKV_AWS_144:Un laboratorio no necesita réplica en otra región.
  # checkov:skip=CKV2_AWS_62:Ningún proceso consume eventos de este bucket.
  # checkov:skip=CKV_AWS_18:Es el destino de los registros; registrarse a sí mismo crea un bucle.
  # checkov:skip=CKV_AWS_145:La entrega de registros de acceso de S3 solo admite SSE-S3.
  bucket_prefix = "${var.prefijo}-registros-"
}

resource "aws_s3_bucket_public_access_block" "privado" {
  for_each                = local.buckets
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "versiones" {
  for_each = local.buckets
  bucket   = each.value.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artefactos" {
  bucket = aws_s3_bucket.artefactos.id

  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.datos.arn
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "registros" {
  bucket = aws_s3_bucket.registros.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "retencion" {
  for_each = local.buckets
  bucket   = each.value.id

  rule {
    id     = "limpiar"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_logging" "artefactos" {
  bucket        = aws_s3_bucket.artefactos.id
  target_bucket = aws_s3_bucket.registros.id
  target_prefix = "artefactos/"
}

data "aws_iam_policy_document" "bucket" {
  for_each = local.buckets

  statement {
    sid       = "SoloHTTPS"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [each.value.arn, "${each.value.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  dynamic "statement" {
    for_each = each.key == "registros" ? [1] : []
    content {
      sid       = "RecibirRegistros"
      actions   = ["s3:PutObject"]
      resources = ["${each.value.arn}/artefactos/*"]

      principals {
        type        = "Service"
        identifiers = ["logging.s3.amazonaws.com"]
      }

      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [data.aws_caller_identity.actual.account_id]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "bucket" {
  for_each   = local.buckets
  bucket     = each.value.id
  policy     = data.aws_iam_policy_document.bucket[each.key].json
  depends_on = [aws_s3_bucket_public_access_block.privado]
}
