"""Testes do token por certificado (asserção JWT assinada com openssl): python3 -m unittest discover -s tests -v"""

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from sentinel import token  # noqa: E402

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
OPENSSL = shutil.which("openssl")


def b64d(texto):
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


class Resposta:
    def __init__(self, status, corpo):
        self.status, self._corpo = status, corpo

    def read(self, n=-1):
        return self._corpo

    def close(self):
        pass


class ConexaoFalsa:
    def __init__(self, status=200, corpo=b'{"access_token": "eyJ0.eyJ0.c2ln"}'):
        self.status, self.corpo, self.pedidos = status, corpo, []

    def request(self, metodo, caminho, corpo, cabecalhos):
        self.pedidos.append((metodo, caminho, corpo, cabecalhos))

    def getresponse(self):
        return Resposta(self.status, self.corpo)

    def close(self):
        pass


@unittest.skipUnless(OPENSSL, "precisa do openssl")
class TestToken(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        pasta = Path(cls.tmp.name)
        cls.chave, pem, cls.der = pasta / "chave.pem", pasta / "cert.pem", pasta / "cert.der"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cls.chave),
                        "-out", str(pem), "-days", "1", "-subj", "/CN=teste"], check=True, capture_output=True)
        subprocess.run([OPENSSL, "x509", "-in", str(pem), "-outform", "DER", "-out", str(cls.der)],
                       check=True, capture_output=True)
        subprocess.run([OPENSSL, "pkey", "-in", str(cls.chave), "-pubout", "-out", str(pasta / "pub.pem")],
                       check=True, capture_output=True)
        cls.cred = token.Credencial(TENANT, CLIENT, cls.der, cls.chave, OPENSSL)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_certificado_confere_com_a_chave(self):
        token.validar_certificado(self.cred)

    def test_assercao_assinada_e_verificavel(self):
        assercao = token.assercao_cliente(self.cred, agora=1_766_000_000)
        partes = assercao.split(".")
        cab, dados = json.loads(b64d(partes[0])), json.loads(b64d(partes[1]))
        self.assertEqual(cab["alg"], "PS256")
        self.assertEqual(cab["x5t#S256"], token.b64url(hashlib.sha256(self.der.read_bytes()).digest()))
        self.assertEqual(dados["aud"], f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token")
        self.assertEqual((dados["iss"], dados["sub"], dados["exp"] - dados["iat"]), (CLIENT, CLIENT, 300))
        pasta = Path(self.tmp.name)
        (pasta / "dados.txt").write_bytes(f"{partes[0]}.{partes[1]}".encode())
        (pasta / "assinatura.bin").write_bytes(b64d(partes[2]))
        verificado = subprocess.run(
            [OPENSSL, "dgst", "-sha256", "-verify", str(pasta / "pub.pem"), "-sigopt", "rsa_padding_mode:pss",
             "-sigopt", "rsa_pss_saltlen:digest", "-signature", str(pasta / "assinatura.bin"),
             str(pasta / "dados.txt")], capture_output=True)
        self.assertEqual(verificado.returncode, 0, verificado.stdout + verificado.stderr)

    def test_pedido_de_token(self):
        conexao = ConexaoFalsa()
        self.assertEqual(token.obter_token(self.cred, fabrica_conexao=lambda: conexao), "eyJ0.eyJ0.c2ln")
        metodo, caminho, corpo, _cab = conexao.pedidos[0]
        campos = parse_qs(corpo)
        self.assertEqual((metodo, caminho), ("POST", f"/{TENANT}/oauth2/v2.0/token"))
        self.assertEqual(campos["grant_type"], ["client_credentials"])
        self.assertEqual(campos["client_assertion_type"], ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"])
        self.assertEqual(campos["scope"], ["https://monitor.azure.com//.default"])

    def test_token_recusado_sem_ecoar(self):
        conexao = ConexaoFalsa(401, b'{"error_description": "segredo-do-corpo"}')
        with self.assertRaises(ValueError) as erro:
            token.obter_token(self.cred, fabrica_conexao=lambda: conexao)
        self.assertNotIn("segredo-do-corpo", str(erro.exception))


if __name__ == "__main__":
    unittest.main()
