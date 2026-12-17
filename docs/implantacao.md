# Roteiro de implantação

Passo a passo, do zero até o honeypot recebendo ataques e mandando eventos ao
Wazuh. Cada etapa termina com uma checagem; não avance se ela falhar.

Tempo estimado: 1 a 2 horas para as etapas 1 a 6. A etapa 7 (agente Wazuh)
depende da central recriada no SEC-06.

| Etapa | Onde | Quem |
|---|---|---|
| 1. Criar a VPS | painel da Vultr | você |
| 2. Preparar a NetBird | painel da NetBird | você |
| 3. Primeiro acesso e usuário admin | console/SSH da VPS | você, com este roteiro |
| 4. Docker, NetBird e repositório | VPS | idem |
| 5. Endurecimento e firewall | VPS | idem |
| 6. Cowrie e lacre de integridade | VPS | idem |
| 7. Agente Wazuh | VPS e central | depois do SEC-06 |

Nunca cole senhas, chaves de setup ou senha de registro do agente em chat,
issue ou commit. Elas vão direto do painel para o terminal da VPS.

---

## 1. Criar a VPS (Vultr)

1. **Deploy +** → **Deploy New Server**.
2. **Type:** Shared CPU → **Cloud Compute – Regular**.
3. **Location:** São Paulo.
4. **Image:** Debian 12 x64.
5. **Plan:** 1 vCPU, 1 GB, 25 GB SSD (US$ 7,50/mês).
6. **Additional features:** desmarque **Auto Backups**. IPv6 pode ficar
   desligado (o firewall do projeto trata só IPv4 no DNAT).
7. **SSH Keys:** adicione a sua chave **pública** (`~/.ssh/id_ed25519.pub`).
   Sem chave, a etapa 5 recusa rodar.
8. **Server Hostname:** `srv-web01` (o mesmo nome que o Cowrie mostra).
9. Firewall da Vultr: **não** associe nenhum grupo. Quem filtra é o nftables.

Checagem: o servidor aparece como **Running**, com um IPv4 público. Anote o IP
(ele pode ir para o chat; não é segredo).

## 2. Preparar a NetBird (painel)

1. **Grupos:** confira que existem `wazuh-manager` (o peer da VPS principal) e
   `admins` (os seus dispositivos). Crie o grupo `honeypot`, vazio.
2. **Access Control → Policies**, duas políticas novas:

   | Nome | Origem | Destino | Protocolo | Portas |
   |---|---|---|---|---|
   | `honeypot-para-wazuh` | `honeypot` | `wazuh-manager` | TCP | 1514, 1515 |
   | `admins-para-honeypot` | `admins` | `honeypot` | TCP | 22022 |

   Confira que **nenhuma outra política** tem `honeypot` como origem, nem a
   política padrão "All" (se ela existir e incluir todos os peers, restrinja-a
   antes de continuar).
3. **Setup Keys → Create Setup Key:**
   - tipo **one-off** (uso único);
   - validade de 1 dia;
   - **Auto-assigned groups:** `honeypot`.

   Copie a chave para colar na etapa 4. Ela só serve uma vez.

Checagem: as duas políticas aparecem ativas e a chave aparece como não usada.

## 3. Primeiro acesso e usuário admin

Do seu PC (troque `IP` pelo IP público):

```bash
ssh root@IP
```

Na VPS, como root:

```bash
apt-get update && apt-get -y full-upgrade
# Usuario admin com a mesma chave que voce colocou no painel
adduser --disabled-password --gecos "" velar
usermod -aG sudo velar
install -d -m 700 -o velar -g velar /home/velar/.ssh
install -m 600 -o velar -g velar /root/.ssh/authorized_keys /home/velar/.ssh/authorized_keys
# sudo sem senha so para este usuario (a senha nunca existe)
echo 'velar ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-velar && chmod 440 /etc/sudoers.d/90-velar
# Imagens da Vultr costumam vir com ufw ligado; ele brigaria com o nftables
if command -v ufw >/dev/null; then ufw --force disable; apt-get -y purge ufw; fi
```

Checagem: **numa segunda janela**, `ssh velar@IP` entra sem pedir senha e
`sudo -n true` não reclama. Só então feche a sessão de root.

## 4. Docker, NetBird e repositório

Como `velar`, com `sudo`:

```bash
# Docker oficial (com o plugin compose), conforme docs.docker.com/engine/install/debian
sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

# NetBird (instalador oficial) e entrada na malha com a chave de uso unico
curl -fsSL https://pkgs.netbird.io/install.sh | sudo sh
sudo netbird up --setup-key 'COLE-A-CHAVE-AQUI'
netbird status | grep -E 'Management|NetBird IP'

# Repositorio do projeto
sudo git clone https://github.com/raphaelguterres/velar-honeypot-portfolio.git /opt/velar-honeypot
```

Checagem: `netbird status` mostra `Management: Connected` e um IP 100.x; no
painel, o peer novo aparece no grupo `honeypot`. Do seu PC (que está em
`admins`), `ping` no IP NetBird do honeypot ainda **não** precisa responder:
as políticas liberam só TCP.

## 5. Endurecimento e firewall

```bash
cd /opt/velar-honeypot
sudo cp hardening/honeypot.env.example /root/honeypot.env
sudo chmod 600 /root/honeypot.env
sudo nano /root/honeypot.env
```

No arquivo, ajuste **só** estas linhas:

- `ADMIN_USER=velar`
- `WAZUH_MANAGER_IP=` o IP NetBird da VPS principal (painel da NetBird).

Depois:

```bash
sudo ./hardening/hardening.sh /root/honeypot.env
```

O script mostra as checagens, instala pacotes, move o SSH real para a 22022
(só pela NetBird) e aplica o firewall **com volta automática em 5 minutos**.

Agora, **do seu PC, numa janela nova**, pela NetBird:

```bash
ssh -p 22022 velar@IP-NETBIRD-DO-HONEYPOT
sudo /opt/velar-honeypot/hardening/hardening.sh --confirm
```

Se essa conexão não funcionar, não faça nada: em 5 minutos o firewall antigo
volta sozinho. O SSH real continua na 22022, então entre por
`ssh -p 22022 velar@IP` (IP público) para investigar e rode o script de novo.
Último recurso: o console web da Vultr (View Console).

Checagem: `--confirm` termina com "confirmado". A partir daqui, o acesso
administrativo é **só** `ssh -p 22022 velar@IP-NETBIRD`.

## 6. Cowrie e lacre de integridade

Pela sessão NetBird:

```bash
cd /opt/velar-honeypot/cowrie
sudo docker compose up -d
sudo docker compose ps          # cowrie "running"
cd .. && sudo ./integrity/install.sh
```

Checagens (critérios da fase 1, especificação seção 4), **do seu PC, fora da
NetBird** (pode ser pelo celular no 4G para garantir IP externo):

```bash
# O IP antes respondia com a chave do SSH real; sem estas opcoes o cliente
# recusa por "host key mudou" (e nao suje o known_hosts com a chave do Cowrie)
ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no root@IP
# cai no Cowrie: senha 123456 recusa, admin entra
```

E na VPS:

```bash
sudo tail -n 3 /srv/cowrie/log/cowrie.json   # o seu IP externo aparece em src_ip
sudo docker exec cowrie python3 -c "import urllib.request;urllib.request.urlopen('http://example.com',timeout=5)" ; \
  sudo journalctl -k --since -2min | grep velar-egress-drop   # saida bloqueada e registrada
```

Do seu PC, `nmap -Pn -p 1-65535 IP` deve mostrar só a 22 aberta (a UDP da
NetBird não aparece num scan TCP).

## 7. Agente Wazuh (depois do SEC-06)

1. Na central: gere a senha de registro (`/var/ossec/etc/authd.pass`) e
   confirme a versão do manager (`/var/ossec/bin/wazuh-control info`).
2. No honeypot, instale o agente **na mesma versão** do manager, pelo
   repositório oficial (packages.wazuh.com), com `WAZUH_MANAGER` apontando
   para o IP NetBird da central.
3. Grave a senha em `/var/ossec/etc/authd.pass` (`chmod 640`,
   `root:wazuh`).
4. Copie os blocos de `wazuh/agent/ossec-localfile.xml` para o
   `/var/ossec/etc/ossec.conf` do agente e reinicie.
5. Na central, instale `wazuh/rules/cowrie_rules.xml` e rode
   `bash tests/logtest.sh` antes (no seu PC) para garantir que as regras
   passam.

Checagem: `agent_control -l` na central mostra `honeypot-cowrie-01` ativo, e um
login no Cowrie gera a regra 100502 no dashboard em menos de 1 minuto. No dia
seguinte, aparece a primeira regra 100525 (lacre de integridade).
