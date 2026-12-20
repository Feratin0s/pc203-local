# Projeto PC203 — Câmera IPC360 Home → Frigate/RTSP (sem nuvem no vídeo)

> **Documento-guia do projeto.** Escrito pra você acompanhar com calma, do zero.
> Status honesto, arquitetura, o que já foi feito, o que falta, e o passo-a-passo.
> Última atualização: 2026-12-19.

---

## 0. STATUS: RESOLVIDO ✅ — standalone funcionando end-to-end

Em 2026-12-19 fechamos o pipeline **completo e sem o app**: o próprio Kali acorda a câmera
pela nuvem, puxa o stream **1080p ao vivo**, decripta e publica em **RTSP limpo** pro Frigate/VLC.
Validado com frame ao vivo (timestamp atual, sem verde) e feed RTSP estável (~20 fps).

### Como rodar

```bash
# 1) servidor RTSP (mediamtx) — deixa rodando
cd <pasta do mediamtx> && ./mediamtx mediamtx.yml      # escuta em :8554

# 2) o receiver standalone (login -> acorda camera -> stream -> decripta -> RTSP)
cd ~/Desktop/pc203-local
PWSDK_LIB=<caminho>/libpwsdknative.so \
  python3 run.py standalone --rtsp rtsp://127.0.0.1:8554/pc203
# reconecta sozinho se cair. Ctrl+C pra parar.
```

- **Ver no VLC (no Kali):** `rtsp://127.0.0.1:8554/pc203`
- **Frigate / outra máquina:** `rtsp://192.168.1.187:8554/pc203`  (IP do Kali na LAN)

### Como funciona o `pc203/standalone.py` (resumo)

1. **Login** `18.230.172.57:19000` (texto puro): manda o frame `0x2789` guardado
   (`pw_templates/login_2789.bin`, com seus tokens) → recebe **SESS2 = `<SESS2>`**
   (fixo do device) + um **mgr-token fresco**.
2. **Mgr** `54.232.194.52:19001`: replica os pacotes capturados
   (`pw_templates/mgr_tx.txt`) **pacote-a-pacote, com o timing original**, só trocando o
   mgr-token no 1º pacote. Isso faz a câmera **abrir o listener 16005**. Mantém vivo com keepalive.
3. **Câmera** `192.168.1.240:16005`: handshake (SESS2) → stream `0x9c45` → decripta
   com a chave `<DECRYPT_KEY>` (`PDS_DESECU::DeSecurity`) → H.264 → ffmpeg → RTSP.

### Limitações / manutenção

- **Tokens de login podem expirar.** Se o login falhar ("token não veio"), reabra o app oficial
  com o **PCAPdroid** capturando, e regenere `pw_templates/` a partir do novo pcap
  (os frames `0x2789` de `:19000` e os pacotes TX de `:19001`). SESS2 continua fixo.
- Precisa do **mediamtx rodando** e da **libpwsdknative.so limpa** (do APK split, 48.662.568 bytes).
- Os templates em `pw_templates/` contêm **tokens da sua conta** → estão no `.gitignore`, não commitar.
- Erros `h264 ... MB` no log do ffmpeg ao conectar são de entrar no meio do GOP; somem no keyframe,
  o Frigate lida bem com isso.

### 3 LENTES SEPARADAS ✅ — `pc203/cams3.py` (demux por cadeia de `frame_num`)

A câmera roda **um encoder H.264 por lente** e **intercala os quadros das lentes no mesmo
socket**, sem campo de lente no header do protocolo (confirmado: `@28`=tipo I/P, `@32`=contador
global de quadro, `@36`=contador global de fragmento — nenhum identifica a lente). Isso causava o
"bug da tela verde": um P-frame de uma lente era decodificado em cima das referências de outra.

**A solução** usa dois sinais do próprio H.264:

1. **P-frame → por continuidade de `frame_num`.** Cada lente tem a sua cadeia de `frame_num`
   (slice header; IDR zera, cada P soma +1, módulo 256 — `log2_max_frame_num=8`). Um P com
   `frame_num F` vai para a lente cuja cadeia está em `last_fn == F-1`. Roteamento
   determinístico → **acaba o verde**.
2. **IDR → por conteúdo.** O IDR decodifica sozinho; decodifico um thumbnail 24×24 RGB e
   classifico por cena (limiar ~3000; no diagnóstico, distância **intra**-lente ≤1688 vs
   **inter**-lente ≥5150 → separa fácil). Assim **cada lente física fica sempre no mesmo feed**.

A única ambiguidade é o "lockstep" do startup (as lentes começam no mesmo `frame_num`); por
isso cada feed só emite a partir do **2º IDR** da sua lente (warmup), entregando ao Frigate uma
cadeia limpa desde o 1º quadro. Colisão de `frame_num` fora disso é desempatada por tamanho
(nunca descarta → não trava a cadeia).

```bash
PWSDK_LIB=<caminho>/libpwsdknative.so \
  python3 run.py cams3 --rtsp-base rtsp://127.0.0.1:8554/pc203
```
Publica feeds separados: `rtsp://.../pc203_1`, `.../pc203_2`, `.../pc203_3`.

- Validado ao vivo (de dia, cores): `_1`/`_2`/`_3` cada um = **uma lente limpa e estável, sem
  verde** (casa "30", portão "32", rua). Em ~1500 quadros contínuos: 0 reinícios, 2 órfãos.
- A 3ª lente (rua) é **intermitente** — a câmera só a transmite com movimento, então `_3` some
  e volta. As duas principais ficam contínuas.
- O mapeamento lente→caminho é pela **ordem em que cada lente aparece** (não é fixo entre
  reinícios). No Frigate rotule cada `pc203_N` com o nome que quiser.

### Rodar no servidor do Frigate (Docker) ✅ — `docker/`

Container leve (`mediamtx` + `run.py cams3` + ffmpeg estático; base `python:3.12-slim`, ~446 MB):

```bash
docker compose up -d --build   # na raiz do projeto (docker-compose.yml fica na raiz)
```
O **`credentials.json`** e os **tokens** (`pw_templates/`) são **montados em runtime**, nunca embutidos na imagem.
`network_mode: host` deixa o container achar a câmera na LAN e publicar o RTSP na :8554 do host.
Detalhes, config de exemplo do Frigate e troca de token: `docker/README.md`.

---

## 1. O objetivo (em uma frase)

Pegar o vídeo da sua câmera **IPC360 Home de 3 lentes** direto na sua rede local,
**descriptografar** esse vídeo, e entregar um **stream RTSP** que o **Frigate** (ou o VLC)
consiga abrir — sem depender do app oficial pra assistir.

**O que você aceita (definido por você):** o "gatilho" pra ligar a câmera pode passar pela
nuvem. O importante é conseguir uma **conexão estável** com o Frigate depois de ligada.

---

## 2. Como a câmera funciona (visão geral)

A câmera NÃO é um servidor RTSP comum. Ela é uma câmera "de nuvem" da fabricante
**Puwell/Virtavo** (marca IPC360). O fluxo real é assim:

```
   [App IPC360]  --login-->  [Servidor de login 18.230.172.57:19000]   (protocolo próprio "PW")
        |                              |
        |  <-- lista de câmeras + senha do dispositivo
        |
        |  --conecta-->  [Servidor "mgr" 54.232.x:19001]  (sessão de stream, dá um TOKEN)
        |                              |
        |                              v
        |                     avisa a câmera: "abra a porta 16005 e aceite o cliente X"
        |
        v
   [Câmera 192.168.1.240:16005]  --vídeo criptografado-->  [App]
```

**Pontos-chave que isso implica:**

- A porta local **16005** da câmera **fica FECHADA** quando o app não está ativo.
  Ela só abre **depois de um sinal da nuvem** (login + mgr), e aceita conexão só de quem
  tem um **token de sessão** válido (chamado aqui de `SESS2`), que é **temporário**.
- O vídeo que trafega no 16005 é **H.264 criptografado seletivamente** (só uma parte dos
  bytes é cifrada, +/- 12%, mais o cabeçalho "SEI"). Sem descriptografar, o VLC/Frigate
  não conseguem decodificar a imagem.

---

## 3. Identidade da SUA câmera (dados capturados)

| Campo | Valor | De onde veio |
|---|---|---|
| Modelo | `00000PA42B0C0C-GMY_11` (firmware V7.02.95) | login |
| Nome | `Entrance` | login |
| IP local | `192.168.1.240` | rede |
| Porta de vídeo | `16005` (abre sob demanda) | pcap |
| **deviceId** | `<DEVICE_ID>` | login/cloud |
| **uuid (MAC)** | `<UUID>` | login/cloud |
| **senha do dispositivo** | `123456` | login (`:19000`) |
| serverCode | `sp` (São Paulo / AWS) | login |
| Conta dona | `<ACCOUNT_ID>` (userId <USER_ID>) | login/cloud |
| Conta compartilhada | `<EMAIL_REDACTED>` (userId <USER_ID2>) | login/cloud |

Handshake observado no 16005 (app → câmera): tipos `0x9c41` (×3), `0x9c4d`, `0x9c42` (×3 = o
"gatilho" do vídeo), com `SESS1 = deviceId em little-endian = 43 d4 2f 3c`,
`SESS2 = <SESS2>` (token da sessão), e um flag `0x29`.

---

## 4. Como capturamos esses dados — **PCAPdroid com decriptação TLS** (sem root)

Tentamos duas rotas que **NÃO funcionaram** (ver seção 7) e uma que **funcionou**:

A fabricante usa HTTPS + um protocolo binário próprio. A sacada foi usar o app **PCAPdroid**
(captura de pacotes no próprio celular, sem root) com o **modo de decriptação TLS ligado**,
filtrando o app IPC360. Com isso:

- O tráfego **DynamoDB/HTTP** (AWS) saiu em **texto claro** → vimos a lista de habilidades,
  conta, deviceId, uuid.
- O **login no `18.230.172.57:19000`** usa um protocolo binário próprio (não é HTTP), mas
  trafega **em claro** (não cifrado além do TLS que o PCAPdroid abriu). Lá apareceu o
  registro do dispositivo com a **senha `123456`**.

### Estrutura do protocolo de login `:19000` (referência)
Cada mensagem: `cc dd ee ff` (magic) + `cmd` (u32 LE) + `a` (u32) + `tamanho` (u64 LE) + corpo.
O registro do dispositivo é o `cmd 0x2741`. Campos de 64 bytes (preenchidos com zeros):

```
offset 0x00  deviceId (u32 LE) = <DEVICE_ID>
offset 0x04  uuid      = "<UUID>"
offset 0x44  modelo    = "00000PA42B0C0C-GMY_11"
offset 0x84  nome@dono = "Entrance@<ACCOUNT_ID>"
offset 0xc4  SENHA     = "123456"     <-- o segredo que faltava
offset 0x104 serverCode= "sp"
```

---

## 5. Como o vídeo é criptografado (o "cadeado")

A biblioteca nativa do app, **`libpwsdknative.so`** (ARM64), faz a criptografia. As funções:

- `PW_PASS_STREAM_SECURITY::ResetCodeOri(this, rawcode, codetype)` — recebe um **segredo cru**
  (`rawcode`) e deriva **8 subchaves DES**. Para `codetype = "default"`, o app monta:

  ```
  rawcode = <senha_do_dispositivo> + <deviceId>     (ex.: "123456" + "<DEVICE_ID>")
  ```

- `PW_PASS_STREAM_SECURITY::PassStreamSecurity(this, buf, len, datatype, flag)` — descriptografa
  o frame. É **seletivo**: só mexe em ~8 posições a cada bloco de 512 bytes (≈12% do slice),
  guiado por um **flag** que vem embutido no cabeçalho **SEI** de cada frame.

Para estudar isso **offline** (sem o celular), montamos um **emulador**: rodamos a
`libpwsdknative.so` dentro de um **Unicorn** (CPU ARM64 emulada em Python) e chamamos as
funções reais da biblioteca sobre os frames capturados no pcap.

> ⚠️ **Detalhe técnico importante:** a sua `libpwsdknative.so` tem os endereços deslocados
> **+0x1000** em relação a uma versão anterior. Offsets corretos nesta build:
> `ResetCodeOri = 0x5170e0`, `PassStreamSecurity = 0x517894`, bloco DES = `0x51992c`.
> (Já corrigido nos scripts.)

---

## 6. STATUS — DECRIPTAÇÃO RESOLVIDA ✅

### ✅ Resolvido (de verdade, com imagem limpa de prova)
- **Captura dos dados** da câmera pela rede, sem root (PCAPdroid + TLS): deviceId, uuid,
  protocolo de login, handshake do 16005.
- **CHAVE REAL recuperada** via patch nativo de log (sem frida): a chave NÃO era a senha
  `123456` — é **`<DECRYPT_KEY>`** = `<CONTA6>` (6 primeiros chars da **conta dona**
  `<ACCOUNT_ID>`) + `<DEVICE_ID>` (deviceId). Codetype `default`.
- **Decryptor certo identificado:** **`PDS_DESECU::DeSecurity`** (NÃO o `PassStreamSecurity`).
  Ele lê o SEI internamente e só altera ~128 bytes por frame. O `PassStreamSecurity` nunca é
  chamado no streaming (confirmado por log no device).
- **IMAGEM LIMPA 1080p decodificada** direto do pcap: `pc203_resultado/camera_1080p.mp4` e
  `amostra_*.png` mostram a cena real da rua, nítida, cor completa, sem corrupção.

### ✅ Como funciona o decode (receita vencedora)
`PDS_DESECU` ctor → `ResetPswd(this, "<DECRYPT_KEY>", "default")` → por frame
`DeSecurity(this, frameBuf, len, 1)`. Emulado em `tools/desec.py` (offsets da lib limpa:
ctor `0x525464`, ResetPswd `0x5254fc`, DeSecurity `0x5255dc`).

### ⚠️ Detalhe menor (só no demo offline)
- A câmera é **triple-lens** e manda vários canais/resoluções. Juntar as 5 conexões TCP da
  captura mistura canais (colisão de nº de frame). No **feed ao vivo isso não existe** (o
  receiver assina 1 canal só). Os I-frames 1080p do canal principal decodificam perfeitos.

### ❌ Falta (o caminho agora está livre)
- Conexão **ao vivo** (receiver → câmera → decrypt DeSecurity → RTSP → Frigate).

---

## 7. Becos sem saída (não repetir)
- **Rootear o Xiaomi 11T (agate):** bloqueado por um "muro" de token de desbloqueio assinado
  (RSA) no bootloader. Sem root de jeito prático.
- **Frida (gadget no APK):** o gadget carrega, mas o app tem **anti-frida agressivo** — detecta
  e se mata num loop de reinício. Não deu pra fazer o hook disparar.
- Por isso a captura foi pela **rede (PCAPdroid)**, que funcionou.

---

## 8. Mapa dos arquivos do projeto

```
pc203-local/
├── run.py                  <- ponto de entrada: run.py cams3 | run.py standalone
├── credentials.json        <- SUAS chaves/tokens (gitignored; copie de credentials.example.json)
├── pw_templates/           <- tokens de login/mgr (gitignored)
├── docker-compose.yml      <- sobe o container (na raiz)
├── pc203/                  <- o pacote (código que roda)
│   ├── config.py           <- lê credentials.json + resolve pw_templates/
│   ├── decrypt.py          <- decryptor PDS_DESECU::DeSecurity (libpwsdknative.so no Unicorn)
│   ├── standalone.py       <- acorda a câmera, decripta, publica 1 feed RTSP
│   └── cams3.py            <- separa as 3 lentes (demux por frame_num) -> 3 feeds RTSP
├── docker/                 <- Dockerfile, entrypoint, mediamtx.yml
├── tools/                  <- scripts de RE/exploração (referência)
│   ├── old_decrypt.py      <- descriptografa um pcap inteiro (caminho PassStreamSecurity)
│   ├── desec.py            <- caminho alternativo (DeSecurity)
│   ├── keysearch.py        <- testa vários candidatos de chave (rawcode)
│   └── pc203_live.py       <- receiver ao vivo (versão anterior; usa o pacote pc203)
├── original/               <- projeto original do AndreaITAL (outra câmera, PC203/PD203L-Y1)
├── PROJETO_PC203.md        <- ESTE guia (leitura principal)
└── HARDWARE_NOTES.md       <- notas técnicas detalhadas (em inglês)
```

### Como rodar o emulador offline (referência de RE)
```bash
# deps: unicorn, pyelftools, capstone
export PWSDK_LIB=/caminho/para/libpwsdknative.so
export CAM_BIN=/caminho/para/cam2app.bin          # frames câmera->app extraídos do pcap
KS='123456<DEVICE_ID>' CODE=default python tools/old_decrypt.py
# -> DECALL.h264  (depois: ffmpeg -f h264 -i DECALL.h264 saida.mp4)
```

---

## 9. Roadmap pra chegar no Frigate/RTSP

### Etapa A — CONFIRMAR a chave e o setup (destravar o decode) 🔑
Como o celular tem anti-frida, a forma mais segura é um **patch estático na
`libpwsdknative.so`** que **registra em log** o `rawcode` real que o app passa pro
`ResetCodeOri` (um "trampolim" nativo que chama `__android_log_print`). Como **não é frida**,
o anti-frida não detecta. Com o `rawcode` real em mãos:
- confirmamos se é `123456`+deviceId (ou outro),
- e vemos o setup correto pra consertar a descriptografia no emulador.

### Etapa B — DECODE limpo offline
Com a chave/setup certos, o `decrypt.py` deve gerar um `.h264` que o ffmpeg decodifica
inteiro. Prova final: um `.mp4` assistível da sua câmera.

### Etapa C — RECEIVER ao vivo → RTSP → Frigate/VLC
1. Deixar a câmera "acordar" (o app ou um gatilho de nuvem abre o 16005 e dá o token `SESS2`).
2. Nosso receiver conecta no `192.168.1.240:16005`, faz o handshake (`SESS1`=deviceId,
   `SESS2`=token da sessão, flag `0x29`), recebe os frames `0x9c45`.
3. Descriptografa cada frame (código da Etapa B) e emite H.264 Annex-B.
4. `ffmpeg` empacota como **RTSP** (ex.: via `mediamtx`) → **Frigate/VLC** abrem.

**Ponto de atenção da Etapa C:** o token `SESS2` é temporário e vem da nuvem. Para uma
conexão **estável**, teremos que ou (a) capturar o `SESS2` a cada sessão, ou (b) reproduzir o
mini-fluxo de nuvem (login `:19000` + mgr `:19001`) pra obter um token novo quando cair.
Isso a gente resolve na Etapa C, depois que o vídeo estiver decodificando.

---

## 10. Resumo pra não se perder

1. **Já temos:** os dados da câmera (senha `123456`, deviceId, etc.) e o mapa de como o vídeo
   é cifrado. Capturados pela rede, sem root.
2. **Falta o principal:** fazer a descriptografia gerar **imagem limpa**. É o nó técnico atual.
3. **Plano:** (A) logar a chave real com um patch nativo (sem frida) → (B) decode limpo offline
   → (C) receiver ao vivo com saída RTSP pro Frigate.
4. **Seu "ok":** o gatilho de nuvem pra ligar a câmera é aceitável; o foco é a conexão estável
   ao Frigate.
```
