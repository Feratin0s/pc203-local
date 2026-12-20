# PC203 — 3 lentes em RTSP pro Frigate (container)

Container leve que:
1. acorda a câmera IPC360 pela nuvem (sem o app),
2. puxa o stream local 1080p e **decripta** (libpwsdknative via Unicorn),
3. **separa as lentes** que vêm multiplexadas num socket só, e
4. publica **feeds RTSP estáveis** (`/pc203_1`, `/pc203_2`, `/pc203_3`) que o Frigate
   enxerga como câmeras normais.

Tudo num processo só: `mediamtx` (servidor RTSP) + `pw_3cams.py` (forwarder em Python).

---

## Como as lentes são separadas (resumo técnico)

A câmera roda **um encoder H.264 por lente** e intercala os quadros das lentes no
mesmo stream, **sem campo de lente no header do protocolo**. Mas cada lente tem a sua
própria cadeia de `frame_num` (campo do slice header H.264): o IDR zera o `frame_num`
e cada P-frame soma +1. Então:

- **P-frame** com `frame_num F` → vai para a lente cuja cadeia está em `last_fn == F-1`
  (roteamento determinístico por continuidade — é isto que **mata a tela verde**, que
  era causada por P-frames de uma lente caírem no decoder de outra).
- **IDR** (`frame_num 0`) → abre/reinicia a cadeia de **uma** lente. Para saber qual,
  decodifico um thumbnail 24×24 do IDR (ele decodifica sozinho) e classifico por
  conteúdo. Assim **cada lente física fica sempre no mesmo feed**.

A única ambiguidade é o "lockstep" do startup (as lentes começam no mesmo `frame_num`);
por isso cada feed só começa a emitir a partir do **2º IDR** da sua lente, garantindo ao
Frigate uma cadeia limpa desde o 1º quadro.

---

## Rodar

A partir da **raiz do projeto** (precisa de `credentials.json` e da pasta
`emu_home/pw_templates/` com os tokens):

```bash
docker compose up -d --build
```

Feeds disponíveis (no host do Frigate):

```
rtsp://127.0.0.1:8554/pc203_1
rtsp://127.0.0.1:8554/pc203_2
rtsp://127.0.0.1:8554/pc203_3
```

Testar:

```bash
ffplay rtsp://127.0.0.1:8554/pc203_2
docker logs -f pc203-3cams
```

> `network_mode: host` deixa o container alcançar a câmera na LAN (192.168.1.240) e
> publicar o RTSP na porta 8554 do host. De outra máquina, use o IP do host no lugar de
> `127.0.0.1`.

---

## Frigate (exemplo de `config.yml`)

```yaml
cameras:
  pc203_gate:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8554/pc203_1
          roles: [detect, record]
    detect: { width: 1920, height: 1080, fps: 5 }
  pc203_house:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8554/pc203_2
          roles: [detect, record]
    detect: { width: 1920, height: 1080, fps: 5 }
  pc203_street:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8554/pc203_3
          roles: [detect, record]
    detect: { width: 1920, height: 1080, fps: 5 }
```

Qual número é qual lente depende da **ordem de descoberta** na sessão (a 1ª lente que
aparece = `_1`). As duas lentes principais (portão e casa) ficam contínuas; a 3ª (rua)
é **intermitente** — a câmera só a transmite com movimento, então `_3` pode sumir e
voltar. Confira pelos snapshots qual é qual e ajuste os nomes no Frigate.

---

## Tokens (importante)

Os arquivos `emu_home/pw_templates/` (`login_2789.bin`, `mgr_tx.txt`) contêm **tokens de
login/mgr da conta** — são **montados em runtime** (`:ro`) e **nunca entram na imagem**.

Quando **expirarem** (o log mostra `login falhou: token nao veio`), recapture:
abra o app com o PCAPdroid, regenere `pw_templates/` (ver `PROJETO_PC203.md`) e
reinicie o container:

```bash
docker compose restart
```

---

## Variáveis de ambiente

| var            | padrão                                | o que é                         |
|----------------|---------------------------------------|---------------------------------|
| `RTSP_BASE`    | `rtsp://127.0.0.1:8554/pc203`         | prefixo dos caminhos RTSP       |
| `FPS`          | `15`                                  | fps declarado pro ffmpeg        |
| `PC203_CAM_IP` | `192.168.1.240`                       | IP local da câmera (muda c/ DHCP) |

---

## Imagem

Multi-stage, base `python:3.12-slim` + `ffmpeg` estático + `mediamtx` + a `.so` do
fornecedor + `unicorn`/`pyelftools`. A `.so` (~48 MB) é proprietária e fica embutida —
a imagem é de **uso local**, não publique.
