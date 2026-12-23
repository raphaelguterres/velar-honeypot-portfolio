"""Etiquetas MITRE ATT&CK do painel, com os criterios das regras do Wazuh e do Sentinel.

O texto do comando vem do atacante. Por isso a busca da chave SSH usa cortes de
texto, e nao a expressao da regra R1: no re do Python ela poderia travar o painel.
"""

from __future__ import annotations

import re

# A ordem e a de exibicao: do acesso ao que foi feito depois dele.
NOMES = {
    "T1110": "Força bruta",
    "T1078": "Contas válidas",
    "T1059.004": "Shell Unix",
    "T1082": "Descoberta do sistema",
    "T1105": "Transferência de ferramentas",
    "T1098.004": "Chave SSH autorizada",
    "T1222.002": "Permissões de arquivo (chattr)",
}
MINIMO_RECON = 3  # comandos de reconhecimento na sessao, como na 100512/100513 e na R4

_RECON = re.compile(r"\b(?:uname|lscpu|nproc|free)\b|/proc/(?:cpuinfo|version)|/etc/os-release")
_CHATTR = re.compile(r"\bchattr\b")
_TEE = re.compile(r"\btee\b")
_ARQUIVO_CHAVE = re.compile(r"\.ssh/authorized_keys2?\b")
_DESTINO_CHAVE = re.compile(r"/\.ssh/authorized_keys2?$")


def contar_recon(cmd: str) -> int:
    return sum(1 for _ in _RECON.finditer(cmd))


def grava_chave(cmd: str) -> bool:
    """O comando escreve em authorized_keys (>, >> ou tee)? So ler o arquivo nao conta."""
    inicio = 0  # comeco do trecho atual, separado por | ; &
    lido = 0
    tem_tee = False
    for achado in _ARQUIVO_CHAVE.finditer(cmd):
        novo = cmd[lido:achado.start()]
        corte = max(novo.rfind(c) for c in "|;&")
        if corte >= 0:
            inicio, tem_tee = lido + corte + 1, False
        tem_tee = tem_tee or bool(_TEE.search(cmd, max(inicio, lido), achado.start()))
        lido = achado.end()
        if tem_tee:
            return True
        antes = cmd[inicio:achado.start()]
        partes = antes.rsplit(None, 1)
        if antes[-1:].isspace() or not partes:
            palavra, resto = "", antes.rstrip()
        else:
            palavra, resto = partes[-1], partes[0] if len(partes) > 1 else ""
        if ">" in palavra or resto.rstrip().endswith(">"):
            return True
    return False


def do_comando(cmd: str) -> set[str]:
    """Tecnicas de um comando sozinho; o reconhecimento e somado na sessao."""
    tecnicas = {"T1059.004"}
    if grava_chave(cmd):
        tecnicas.add("T1098.004")
    if _CHATTR.search(cmd):
        tecnicas.add("T1222.002")
    return tecnicas


def do_arquivo(caminho: str, transferido: bool) -> set[str]:
    """Arquivo criado por redirecionamento nao e transferencia (T1105)."""
    tecnicas = {"T1105"} if transferido else set()
    if _DESTINO_CHAVE.search(caminho):
        tecnicas.add("T1098.004")
    return tecnicas


def listar(tecnicas) -> list[dict]:
    return [{"id": cod, "nome": nome} for cod, nome in NOMES.items() if cod in tecnicas]
