"""Esquema das tabelas do Sentinel: fonte unica para o enviador, a DCR e as tabelas.

TimeGenerated nao entra aqui: e a hora de chegada, posta pela DCR.
Tipos do Log Analytics: string, int, real, boolean, datetime.
"""

SENSOR = "velar-hp01"
PREFIXO_ID = "h1_"
LIMITE_COMANDO = 4096
LIMITE_TEXTO = 4096  # teto dos outros campos de texto livre (o atacante controla)

COLUNAS = (
    ("EventTime", "datetime"),
    ("EventId", "string"),
    ("EventType", "string"),
    ("Sensor", "string"),
    ("SessionId", "string"),
    ("SrcIp", "string"),
    ("SrcNet", "string"),
    ("SrcPort", "int"),
    ("Country", "string"),
    ("AsnLabel", "string"),
    ("Username", "string"),
    ("Command", "string"),
    ("CommandTruncated", "boolean"),
    ("ClientVersion", "string"),
    ("Hassh", "string"),
    ("KeyFingerprint", "string"),
    ("FileSha256", "string"),
    ("DestFile", "string"),
    ("FileName", "string"),
    ("Url", "string"),
    ("UrlMasked", "string"),
    ("DurationSeconds", "real"),
    ("SenderSent", "int"),
    ("SenderBacklog", "int"),
)

COLUNAS_HASH = (
    ("FileSha256", "string"),
    ("VtMalicious", "int"),
    ("VtSuspicious", "int"),
    ("VtUndetected", "int"),
    ("VtLabel", "string"),
    ("VtFirstSeen", "datetime"),
    ("LookupTime", "datetime"),
    ("NotFound", "boolean"),
)

EVENTOS_ENVIADOS = frozenset({
    "cowrie.session.connect",
    "cowrie.session.closed",
    "cowrie.login.success",
    "cowrie.login.failed",
    "cowrie.client.version",
    "cowrie.client.kex",
    "cowrie.client.fingerprint",
    "cowrie.command.input",
    "cowrie.session.file_download",
    "cowrie.session.file_download.failed",
    "cowrie.session.file_upload",
})

EVENTO_PULSACAO = "velar.sender.heartbeat"
