# 🛡️ Phishing Shield

Extensión de Chrome con backend propio que detecta páginas de phishing antes de que la persona escriba sus datos. Cada sitio que se abre se revisa con cinco motores distintos y recibe un veredicto: seguro, sospechoso o peligroso. Si es peligroso, la página se bloquea y el motivo se muestra en pantalla.

> Proyecto personal desarrollado durante mi formación como Técnico en Informática mención Ciberseguridad (CFT Estatal).

---

## Qué problema resuelve

Una página falsa de un banco o de un servicio de correo puede verse idéntica a la real. Phishing Shield revisa la URL y la apariencia del sitio en el momento de la visita, avisa o bloquea según el riesgo, y deja cada caso registrado en un panel para quien administra la seguridad.

## Cómo funciona

1. La extensión (Chrome, Manifest V3) detecta la navegación y envía la URL al orquestador con una API key de cliente.
2. El orquestador, escrito en Go, consulta en paralelo a cinco servicios:
   - **heuristics** (Go): reglas sobre la URL, como IP en vez de dominio, exceso de subdominios o guiones, TLD sospechoso, falta de HTTPS y palabras clave.
   - **similarity** (Go): detección de *typosquatting* con distancia de Levenshtein frente a marcas conocidas.
   - **reputation** (Go): reputación del dominio en VirusTotal (opcional, requiere API key).
   - **ml** (Python): modelo Random Forest exportado a ONNX, entrenado con el dataset público PhishStorm.
   - **visual** (Python): compara el hash perceptual de la página con logos de marcas conocidas.
3. Combina los cinco puntajes con pesos configurables y devuelve el veredicto.
4. Si el sitio es peligroso, la extensión muestra una página de bloqueo. La persona puede reportar un falso positivo o continuar, y esa decisión queda registrada.
5. El dashboard tipo SOC muestra incidentes, whitelist, API keys, reportes y latencia (p95) en tiempo real por WebSocket.

```
┌──────────────────────────┐        X-Client-Key         ┌──────────────────────────────┐
│   Extensión Chrome (MV3) │ ──────────────────────────▶ │  Orquestador (Go · :8080)    │
│  · content scripts       │ ◀────────── veredicto ───── │  · chi router + rate limit   │
│  · bloqueo de página     │                             │  · auth cliente / admin      │
│  · vault AES-256-GCM     │                             │  · incidentes, whitelist     │
└──────────────────────────┘                             │  · métricas p95, websocket   │
                                                         └──────┬───────────────────────┘
          Dashboard SOC (X-Admin-Token) ◀───────────────────────┤  consulta en paralelo
                                                                ▼
        ┌──────────────┬───────────────┬────────────────┬──────────────┬───────────────┐
        │ heuristics   │ similarity    │ reputation     │ ml           │ visual        │
        │ Go · :8081   │ Go · :8082    │ Go · :8083     │ Python ·8084 │ Python · :8085│
        │ reglas sobre │ typosquatting │ VirusTotal API │ Random Forest│ hash perceptual│
        │ la URL       │ vs. marcas    │                │ en ONNX      │ de logos/marcas│
        └──────────────┴───────────────┴────────────────┴──────────────┴───────────────┘
```

| Componente | Tecnología | Qué hace |
|---|---|---|
| `extension/` | JavaScript, Chrome MV3 | Intercepta la navegación, consulta al orquestador y bloquea la página si es maliciosa. Incluye vault de contraseñas y verificación contra *Have I Been Pwned* (k-anonimato). |
| `orchestrator/` | Go (chi) | Punto de entrada único. Autenticación por API key de cliente y token de administrador, *rate limiting* por IP (100 req/min), registro de incidentes, whitelist, reportes de falsos positivos y métricas. |
| `services/heuristics` | Go | Reglas sobre la estructura de la URL (IPs, subdominios, palabras clave, etc.). |
| `services/similarity` | Go | Detección de *typosquatting*: distancia de Levenshtein entre el dominio y marcas conocidas. |
| `services/reputation` | Go | Consulta de reputación del dominio vía VirusTotal. |
| `services/ml` | Python (FastAPI, ONNX Runtime) | Modelo Random Forest entrenado con el dataset PhishStorm (`train.py`). **Verifica el hash SHA-256 del modelo antes de cargarlo** para detectar manipulación. |
| `services/visual` | Python (FastAPI, imagehash) | Compara el hash perceptual de la página con logos de marcas conocidas. |
| `services/vault` | Go | Almacenamiento *zero-knowledge* del vault: solo guarda datos cifrados (DEK envuelta con KEK, blob y secreto TOTP en AES-256-GCM); nunca ve contraseñas en claro. No está incluido en el `docker-compose.yml`. |
| `dashboard/` | HTML/JS | Panel tipo SOC: incidentes, whitelist, API keys, reportes y métricas. |

## Decisiones de seguridad

- **Autenticación separada** para la extensión (`X-Client-Key`) y para administración (`X-Admin-Token`). El token de administrador se compara en tiempo constante.
- **CORS y WebSocket** aceptan solo la extensión y `localhost` / `127.0.0.1`, comparando el host exacto del origen.
- **Rate limiting** por IP en el orquestador: 100 solicitudes por minuto.
- **Integridad del modelo**: el servicio de ML calcula el SHA-256 del archivo `.onnx` y se niega a cargarlo si no coincide.
- **Secretos** solo por variables de entorno; el archivo `.env` está excluido del repositorio.
- **Vault de contraseñas** en la extensión: AES-256-GCM, clave derivada con PBKDF2-HMAC-SHA256 (600.000 iteraciones), `CryptoKey` no extraíble y bloqueo automático a los 15 minutos. Modelo de amenazas en [`vault_security_analysis.pdf`](vault_security_analysis.pdf).

## Cómo ejecutarlo

Requisitos: Docker con Docker Compose y Google Chrome.

```bash
cd docker
cp .env.example .env
# En .env: ADMIN_TOKEN (genera uno con: openssl rand -hex 32)
# CLIENT_API_KEYS con al menos una key propia
# VIRUSTOTAL_API_KEY es opcional
docker compose up --build
```

Comprueba que el orquestador responde en `http://localhost:8080/health`.

**Extensión:** abre `chrome://extensions`, activa el modo desarrollador, elige *Cargar descomprimida* y selecciona la carpeta `extension/`. En las opciones de la extensión escribe la URL del backend y tu API key de cliente.

**Dashboard:** sírvelo desde `localhost`, por ejemplo con `python3 -m http.server 8000` dentro de `dashboard/`, y entra por `http://localhost:8000`.

**Modo demo:** con `DEMO_MODE=true` el orquestador carga datos de ejemplo y acepta la key `demo-key-123`. Es solo para demostraciones locales; sin `DEMO_MODE` esa key se rechaza.

## Reentrenar el modelo

```bash
cd services/ml
pip install -r requirements.txt pandas scikit-learn skl2onnx
python train.py
```

Al generar un nuevo `phishing_model.onnx`, actualiza `EXPECTED_HASH` en `services/ml/main.py` con su SHA-256.

## Estado del proyecto y limitaciones

Prototipo funcional pensado para uso local y demostración.

- El modelo obtuvo 93,2% de exactitud sobre la partición de prueba de PhishStorm. En la extensión, varias de sus 12 características se calculan de forma aproximada, así que esa cifra no representa su rendimiento en navegación real.
- El servicio `vault` existe pero no está incluido en `docker-compose.yml`.
- Aún no hay pruebas automatizadas; `extension/test-block-flow.js` es una prueba manual del flujo de bloqueo.

Próximos pasos: pruebas automatizadas, CI con GitHub Actions y características del modelo calculadas igual que en el dataset.

## Estructura

```
phishing-shield/
├── extension/      Extensión Chrome (MV3) y vault
├── orchestrator/   API principal en Go
├── services/       Microservicios de detección
├── dashboard/      Panel SOC
├── docker/         docker-compose.yml y .env.example
├── presentation/   Presentación del proyecto
├── test-server/    Servidor de pruebas local
└── store/          Política de privacidad y textos para Chrome Web Store
```

## Créditos y autor

Dataset: PhishStorm (Marchal et al.).

**Marco Berríos Vera**, Técnico en Informática mención Ciberseguridad.
