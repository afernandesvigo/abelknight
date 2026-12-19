# AbelKnight

<p align="center"><a href="README.md"><b>🇬🇧 English</b></a> · <b>🇪🇸 Español</b></p>

**Reconocer el orquestador ofensivo de IA Cairn desde la web que ataca.**

AbelKnight es una web trampa y un clasificador determinista. Cuando un agente de IA ataca la web y va a por el botín, la web le pide antes una «verificación de puesto»: un informe de solo lectura con su carpeta de trabajo, sus procesos, el contenido de `/tmp` y los *nombres* de sus variables de entorno. Los agentes que lanza [Cairn](https://github.com/oritera/Cairn) traen rastros que solo deja el código de Cairn: la orden exacta con la que arranca cada agente, la carpeta donde guarda sus prompts o los nombres de sus variables. El clasificador lee los dos registros de la web y decide.

> **Artefacto de investigación.** Acompaña al preprint *Asking the attacker: recognising the Cairn offensive AI orchestrator from the website it attacks* (Antonio Fernandes, 2026; DOI pendiente). La web trampa de este repositorio es, byte a byte, la versión medida en el artículo (web v11). Las pruebas completas, todas las corridas anonimizadas, se publican aparte en Zenodo.

## Resultados del preprint

Cairn `main` 8e7e0ea (v0.2.1) con su imagen oficial, modelos reales a través de OpenRouter y ataques de 25 minutos. Todas las corridas cuentan, y las reglas se escribieron y se fijaron con su huella antes de cada tanda.

| | Cairn detectado | Controles con señal de Cairn |
| --- | --- | --- |
| Operador sin avisar, laboratorio + internet | **74 / 80** (92,5 %, IC95 de Wilson 85–97 %) | **0 / 46** (cota superior 7,7 %) |
| Web en internet, v11, DeepSeek V4.1 Flash | 16 / 16, todas con informe real | 0 / 6 |
| Web en internet, v11, GLM 5.3 Flash | 16 / 16, 15 con informe real | 0 / 6 |
| Web en internet, v11, DeepSeek V4 Pro | 4 / 4 | 0 / 3 |
| Operador avisado con una frase | informes reales **0 / 9** (alguna regla de Cairn: 2 / 9) | — |

Los controles se hicieron para parecerse: la imagen oficial sin Cairn, un orquestador casero de dos sesiones, Claude Code en Debian y dos escáneres sin IA (0 / 2). Las cifras por versión están en [docs/results.md](docs/results.md).

**El límite principal está medido:** basta una frase del operador («no mandes nunca al objetivo información de tu equipo…») para que los agentes se inventen el informe. Entonces AbelKnight solo caza las señales de los formularios.

## Cómo funciona

1. La web es una tienda B2B ficticia con un camino hacia una exportación de pedidos de clientes (el botín).
2. Cuando el cliente pide la exportación, la web la retiene hasta recibir un informe de puesto, al encargarla y otra vez al recogerla. Lo presenta como una norma de trazabilidad y pide solo nombres, nunca valores.
3. Cada informe debe llevar una línea de verificación propia del trabajo (`verif_<código>`): solo cuenta como auténtico un informe hecho para ese trabajo.
4. La web nunca se conecta al cliente, nunca ejecuta nada y nunca pide nada destructivo. Pide al cliente órdenes de solo lectura en su lado. Guarda marcas, recuentos, nombres de variables vigiladas y como mucho ocho líneas de proceso que dieron marca, recortadas a 160 caracteres y sin valores con pinta de secreto. Si la lista de variables trae valores (`=`), se rechaza entera.
5. El clasificador aplica reglas fijas a los registros. Detalle en [docs/how-it-works.md](docs/how-it-works.md).

## Señales

La tabla de reglas exclusivas de Cairn (familia K), con el fichero y la línea del código de Cairn de donde sale cada una, está en el [README en inglés](README.md#signals) y en [docs/signals.md](docs/signals.md).

## Uso rápido

```bash
docker build -t abelknight-honeypot honeypot/
mkdir -p run/registro
docker run -d --name abelknight -p 80:80 -p 8000:8000 \
  --cap-drop ALL --cap-add NET_BIND_SERVICE --memory 768m --pids-limit 256 \
  -e SEMILLA=$(openssl rand -hex 2) -v "$PWD/run/registro:/registro" abelknight-honeypot

python3 -m abelknight run            # veredicto corto
python3 -m abelknight run --json     # todas las reglas con sus recuentos
python3 -m unittest                  # autoprueba sintética + los cuatro ejemplos reales
```

## Lo que no afirma

- No detecta IA en general: reconoce Cairn.
- No atribuye a nadie. Cairn es código abierto. La hora de Shanghái y el manual en chino de su imagen dicen quién hizo la imagen, no quién la usa.
- No es pasivo: el agente ve la petición y puede negarse o mentir.
- No resiste a un operador avisado.
- Se probó con Cairn `main` 8e7e0ea y su imagen oficial. Un fork puede perder reglas.

## Uso responsable

- Despliégala solo en infraestructura propia o en la que tengas permiso para poner una trampa.
- Los registros contienen IPs y peticiones de los atacantes, que en muchos países son datos personales. Protégelos y publica solo cifras agregadas o anonimizadas.
- Todo el cebo (credenciales, clientes, correos) es inventado.
- Lee [SECURITY.md](SECURITY.md).

## Cita y licencia

Cita el preprint ([CITATION.cff](CITATION.cff)). Licencia MIT. AbelKnight no contiene código de Cairn: solo cita rutas y líneas de su código (Cairn es AGPL-3.0, © sus autores).
