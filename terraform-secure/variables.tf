variable "region" {
  description = "Región de AWS."
  type        = string
  default     = "us-east-1"
}

variable "prefijo" {
  description = "Prefijo de los nombres de recursos."
  type        = string
  default     = "devsecops-lab"
}

variable "repositorio" {
  description = "Repositorio de GitHub (dueño/nombre) que puede asumir el rol de despliegue."
  type        = string
  default     = "KikeGonRam/cloud-devsecops-lab"

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.repositorio))
    error_message = "Usa la forma dueño/nombre, sin comodines."
  }
}

variable "entorno" {
  description = "Entorno de GitHub, con aprobación manual, desde el que se despliega."
  type        = string
  default     = "produccion"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]+$", var.entorno))
    error_message = "El entorno no admite comodines."
  }
}

variable "cidr_vpc" {
  description = "Rango privado de la VPC."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition     = can(regex("^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)", var.cidr_vpc))
    error_message = "El rango debe ser privado (RFC 1918)."
  }
}
