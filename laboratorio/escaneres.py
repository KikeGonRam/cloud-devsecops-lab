"""Argumentos de cada escáner.

"puerta" revisa el código que se publicaría y devuelve error si hay hallazgos.
"demo" revisa el material inseguro y solo genera el informe; decide expectativas.py.
"""

IMAGENES = {"segura": "imagen-segura.tar", "vulnerable": "imagen-vulnerable.tar"}

INFORME_RIESGO = "trivy-riesgo.json"

_REGLAS_SEMGREP = ["--config=config/semgrep-rules.yml", "--config=p/python", "--config=p/flask"]

# -silent evita actualizar complementos: la versión probada es la de la imagen fijada.
_ZAP = ["zap-baseline.py", "-z", "-silent"]

PUERTA = {
    "gitleaks": [
        [
            "git",
            "/repo",
            "--config=.gitleaks.toml",
            "--redact",
            "--no-banner",
            "--report-format=sarif",
            "--report-path=/informes/gitleaks.sarif",
        ],
    ],
    "semgrep": [
        [
            "semgrep",
            "scan",
            *_REGLAS_SEMGREP,
            "--error",
            "--quiet",
            "--exclude=app/vulnerable",
            "--exclude=config/semgrep-rules.py",
            "--sarif-output=/informes/semgrep.sarif",
            "app",
            "laboratorio",
        ],
    ],
    "trivy": [
        [
            "image",
            f"--input=/informes/{IMAGENES['segura']}",
            "--scanners=vuln,secret,misconfig",
            "--severity=HIGH,CRITICAL",
            "--ignorefile=config/trivy-ignore.yaml",
            "--format=json",
            "--output=/informes/trivy.json",
            "--exit-code=1",
            "--quiet",
        ],
        # Todas las gravedades: riesgo.py decide cuáles bloquean por EPSS o KEV.
        [
            "image",
            f"--input=/informes/{IMAGENES['segura']}",
            "--scanners=vuln",
            "--ignorefile=config/trivy-ignore.yaml",
            "--format=json",
            f"--output=/informes/{INFORME_RIESGO}",
            "--quiet",
        ],
    ],
    "checkov": [
        [
            "--directory=terraform-secure",
            "--framework=terraform",
            "--compact",
            "--quiet",
            "--output=cli",
            "--output=sarif",
            "--output-file-path=console,/informes/checkov.sarif",
        ],
        ["--file=app/Dockerfile", "--framework=dockerfile", "--compact", "--quiet"],
    ],
    "actionlint": [["-color"]],
    "zizmor": [["--offline", "--persona=pedantic", ".github"]],
    "zap": [
        [
            *_ZAP,
            "-t",
            "http://segura:5050/",
            "-c",
            "zap-reglas.conf",
            "-J",
            "zap-segura.json",
            "-r",
            "zap-segura.html",
            "-x",
            "zap-segura.xml",
        ],
    ],
}

DEMO = {
    "gitleaks": [
        [
            "dir",
            "app/vulnerable",
            "--config=config/gitleaks-base.toml",
            "--redact",
            "--no-banner",
            "--exit-code=0",
            "--report-format=json",
            "--report-path=/informes/demo-gitleaks.json",
        ],
    ],
    "semgrep": [
        [
            "semgrep",
            "scan",
            *_REGLAS_SEMGREP,
            "--quiet",
            "--json-output=/informes/demo-semgrep.json",
            "app/vulnerable",
        ],
    ],
    "trivy": [
        [
            "image",
            f"--input=/informes/{IMAGENES['vulnerable']}",
            "--scanners=vuln",
            "--format=json",
            "--output=/informes/demo-trivy.json",
            "--quiet",
        ],
    ],
    "checkov": [
        [
            "--directory=terraform-insecure-demo",
            "--framework=terraform",
            "--soft-fail",
            "--quiet",
            "--output=json",
            "--output-file-path=/informes/demo-checkov",
        ],
    ],
    "zap": [
        [
            *_ZAP,
            "-t",
            "http://vulnerable:5050/",
            "-I",
            "-J",
            "demo-zap.json",
            "-r",
            "demo-zap.html",
            "-x",
            "demo-zap.xml",
        ],
    ],
}

INFORME_DEMO = {
    "gitleaks": "demo-gitleaks.json",
    "semgrep": "demo-semgrep.json",
    "trivy": "demo-trivy.json",
    "checkov": "demo-checkov/results_json.json",
    "zap": "demo-zap.json",
}

REGLAS_SEMGREP = ["semgrep", "scan", "--test", "--config=config/semgrep-rules.yml", "config/semgrep-rules.py"]

SBOM = [f"docker-archive:/informes/{IMAGENES['segura']}", "--output=cyclonedx-json=/informes/sbom.cdx.json"]

# Escáneres que necesitan una imagen exportada o un servicio en marcha.
NECESITA_IMAGEN = {"trivy"}
NECESITA_SERVICIO = {"zap"}
