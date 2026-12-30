# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · **Español** · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · [Português](SHOWCASE.pt.md) · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

NetMonitor muestra qué programas de tu PC con Windows están hablando con quién y te deja intervenir: bloquear, desviar, frenar, medir. Es un programa de escritorio nativo (C++ y Qt 6) para Windows 10 y 11, versión 1.0. La interfaz está disponible en 13 idiomas.

![Vista de red: el PC en el centro, rodeado de los programas y sus destinos](img/es/netz.png)
*La vista de red. Los puntos en movimiento siguen el tráfico medido. Las conexiones y los valores de la imagen son ejemplos.*

## ¿Para quién es?

**Muy adecuado para**

- **Curiosos y precavidos** que quieren saber adónde se conecta cada programa y que los nuevos pregunten antes de salir a Internet.
- **Jugadores y personas que hacen muchas llamadas**, cuyo ping se dispara con cada descarga.
- **Quien tenga una línea inestable** y quiera saber si falla el cable, el router o el proveedor.
- **Personas con interés técnico** que quieren ajustar adaptadores, DNS, MTU y TCP en un solo lugar.

**Menos adecuado para**

- **Empresas con muchos PC:** no hay administración central.
- **Controlar toda la red doméstica:** NetMonitor muestra los dispositivos de la red, pero solo mide y limita el PC en el que se ejecuta.
- **Sustituir a un antivirus:** no detecta software malicioso.
- **PC sin derechos de administrador:** el programa los pide al iniciarse.

## Qué puede hacer

### Red: ver qué ocurre

- Todas las conexiones por programa, como gráfico animado y como tabla
- De cada conexión: destino, servicio, lugar aproximado, operador y volumen de datos
- Filtros para Internet, red doméstica, conexiones entrantes y activas, además de una búsqueda
- Vista propia para paquetes individuales
- Ruta de la conexión con un clic: ruta de Windows y estaciones intermedias hasta el extremo remoto, medidas con unos pocos paquetes ICMP. Los destinos bloqueados y el destino detrás de un proxy nunca se consultan.
- Con clic derecho en la lista o el gráfico: pausar (también 5, 15 o 60 minutos), bloquear, desconectar o desviar

Los lugares proceden de una base de datos incluida. No se consulta nada en Internet.

### Cortafuegos: los programas nuevos preguntan antes

<img src="img/es/nachfrage.png" width="430" alt="Pregunta: curl.exe quiere acceder a Internet">

- Los programas desconocidos quedan bloqueados hasta que respondas: *Permitir*, *Solo esta vez* o *Bloquear*
- Si un programa permitido cambia de lugar, por ejemplo al reinstalarlo en otra unidad, el permiso sigue valiendo. Se reconoce por su contenido o por su nombre y la firma válida del fabricante
- Reglas propias para programas, direcciones y puertos, con caducidad opcional
- Abrir puertos, si quieres solo para la red doméstica
- Bloquear las conexiones TCP entrantes con una casilla
- *Bloquear todo* desconecta el PC de la red al instante
- Bloquear países enteros y operadores de red, con excepciones para programas y direcciones
- Vista *Privacidad*: qué programa habla con qué servicio y con qué regularidad; los servicios conocidos de publicidad y estadísticas están marcados
- *Protección contra amenazas*: registrar o bloquear conexiones con intervalos de direcciones de listas de bloqueo públicas, con excepciones; desactivada de fábrica
- Exportar e importar reglas o volver a versiones anteriores

En el primer inicio, los programas que estén en línea durante el primer minuto se consideran permitidos. Los servicios básicos de Windows y las conexiones a la red doméstica salen sin preguntar.

### DNS y bloqueador: bloquear anuncios en todo el PC

![Panel de la protección DNS con consultas, bloqueos y servidores activos](img/es/dns.png)
*El panel de la protección DNS, aquí con valores de ejemplo.*

- Un servicio propio de Windows responde a las consultas DNS de todo el PC y bloquea publicidad, rastreo y dominios peligrosos según listas de filtros (HaGeZi, OISD, AdGuard, StevenBlack o propias)
- Servidores DNS de un catálogo o a mano, también cifrados con DoH, DoT, DoQ y DNSCrypt, con medición de velocidad y cambio automático si uno falla
- **Adaptativo – baja latencia**, recomendado para conexiones normales: prefiere servidores DNS rápidos y estables y consulta un segundo solo cuando el primero es inusualmente lento
- **Adaptativo Plus – conexiones inestables**, recomendado si hay cortes frecuentes o pérdida de paquetes: ayudan hasta tres servidores DNS y los tiempos de espera se adaptan. En una conexión estable no aporta ninguna ventaja medible.
- Reglas propias como texto con la sintaxis de AdGuard, listas de bloqueo y de permitidos, respuestas DNS fijas para nombres concretos y un probador que muestra qué regla se aplica y por qué
- Historial de consultas y resumen por programa, siempre que Windows revele el programa. Se guarda solo en tu PC y se puede desactivar.
- Si quieres, se impone a todos los programas y navegadores: los servidores DNS ajenos conocidos quedan bloqueados mientras NetMonitor está en marcha
- Evita la detección de bloqueadores de muchas páginas: los servidores que solo buscan un bloqueador siguen accesibles, y así bild.de, por ejemplo, ya no redirige. Se puede desactivar o reforzar
- Caché con precarga, SafeSearch y uso compartido con otros dispositivos de la red doméstica
- Se pueden ajustar el modo de bloqueo (estándar, IP nula, NXDOMAIN, REFUSED o IP propia), los límites de TTL, la caché optimista, el tiempo de espera, los servidores DNS de arranque y el límite de consultas
- Los ajustes, las listas de bloqueo y de permitidos y las reglas propias se pueden exportar como un `adblock.json` legible, editar y volver a importar
- API para paneles como [Homarr](https://homarr.dev/docs/integrations/adguard-home/): añádela allí como integración «AdGuard Home» para ver las cifras del bloqueador y pausarlo. Desactivada de serie; el nombre de usuario y la contraseña los eliges en los ajustes de DNS
- Desactivado de fábrica. Al desactivarlo, Windows recupera su servidor DNS anterior.

**Límites:** un filtro DNS solo bloquea dominios completos. Los anuncios en vídeos de YouTube vienen de los mismos servidores que los vídeos y se quedan. El número de bloqueos cuenta consultas DNS, no anuncios. Un proveedor DNS fijado en el navegador debe desactivarse allí.

![Pestaña de reglas propias con un campo de texto y reglas en color](img/es/dns-regeln.png)
*Reglas propias, una por línea.*

### Línea: repartir el ancho de banda

![Control de ancho de banda con descarga y subida](img/es/bandbreite.png)
*Control de ancho de banda, aquí con valores de ejemplo.*

- Reparte la línea de forma justa entre los programas y mantiene cortas las colas (según los métodos CAKE y FQ-CoDel)
- Por programa: velocidad máxima, mínimo garantizado y prioridad
- Opcional y automático: prioridad para los juegos en marcha y subida reservada para OBS y otros programas de streaming
- Mide la capacidad de la línea con un botón
- Baja la velocidad por sí solo cuando los tiempos de respuesta suben con carga
- No toca el tráfico de la red doméstica

### Línea: supervisar y probar

![Supervisión de la línea con ping, jitter y pérdida de paquetes](img/es/leitung.png)
*Medición continua al router y a Internet, aquí con valores de ejemplo.*

- Ping, jitter y pérdida de paquetes cada segundo, por separado para router e Internet
- Test de bufferbloat con nota de A+ a F: ¿cuánto se ralentiza la línea a plena carga? También avisa de picos breves (P95).
- Historial de hasta 12 meses, con los programas que más consumen
- Detecta llamadas de voz y vídeo (Discord, Teams, Zoom, TeamSpeak …) y su pérdida de paquetes
- Encuentra el tamaño de paquete adecuado (MTU) y ajusta los valores TCP. Los valores TCP originales se pueden restaurar.
- Vista semanal de las horas en que la conexión va mal
- Límites de datos por programa al día, a la semana y al mes, con aviso y bloqueo opcional
- Panel FritzBOX con el rendimiento en directo de toda la conexión, estado de Internet, prueba de conexión e historial de la dirección IP pública

### Línea: test de estabilidad

![Test de estabilidad con el router y dos destinos en Internet](img/es/stabilitaet.png)
*Tiempos de respuesta del router y de Internet comparados, aquí con valores de ejemplo. Cada punto de la línea es una petición real.*

- Mide varios destinos a la vez, durante 1 a 60 minutos o hasta que lo detengas, cada 0,25 a 5 segundos
- Muestra mediana, P95, variación y tiempos agotados, y reconoce si un corte está en el router o más allá
- Test de carga opcional: ¿cuánto suben los tiempos de respuesta con descarga y subida al máximo?
- Mediciones avanzadas opcionales: P99, distribución, tasa de éxito, tiempo entre cortes, peor minuto, tendencia y recuperación tras la carga. También como CSV o `.cbor.zst`.
- También mide el tiempo de respuesta HTTPS de un servidor propio. Basta una dirección que responda con el estado 204.
- Exportación en CSV y `.cbor.zst`, anónima si quieres

### Diagnóstico: encontrar el fallo

![Vista wifi con intensidad de señal y ocupación de canales](img/es/wlan.png)
*Vista wifi, aquí con valores de ejemplo.*

| Herramienta | Responde a la pregunta |
|---|---|
| Test de velocidad | ¿Qué velocidad tiene la línea y cuál tenía antes? |
| DNS | ¿Qué servidor DNS responde más rápido? |
| Prueba de DNS | ¿Qué servidores DNS ve Internet y detectan respuestas falsificadas? |
| Ruta (traceroute, MTR) | ¿En qué salto se pierden paquetes? Exportación en CSV. |
| Wifi | ¿Qué tal es la señal y qué canal está libre? |
| Revisar adaptador | ¿Falla algo en la conexión, el DNS, el tamaño de paquete o el cable? |
| Cortes | ¿Cuándo se cayó la línea, y fue el router o el proveedor? |
| Sockets | ¿Qué programa mantiene abierta qué conexión y en qué estado TCP? |
| Picos de carga | ¿Hay picos de pocos milisegundos que ningún indicador por segundo muestra? Una medición fina encuentra también picos de latencia y posibles microcortes. |

### Diagnóstico: prueba de DNS

![Prueba de DNS con los resolutores observados y la comprobación de DNSSEC](img/es/dnstest.png)
*La prueba de DNS, aquí con valores de ejemplo.*

- Muestra los servidores DNS configurados en cada adaptador y los resolutores que ve de verdad un servidor de prueba en Internet
- Si quieres, los compara con los proveedores que esperas. Así se nota cuando el DNS esquiva la VPN.
- Comprueba con respuestas válidas y defectuosas a propósito si DNSSEC funciona
- El modo *Local* solo comprueba si responden los servidores DNS de tu red doméstica y no envía nada a Internet. Las exportaciones se pueden enmascarar.

### Desvío: proxies por programa o dominio

- Envía programas o dominios concretos por proxies SOCKS5 o HTTP, por ejemplo por un servicio Tor en marcha
- Funciona con programas que respetan el proxy de Windows y, si quieres, también con los que lo ignoran
- **No vale para juegos ni tráfico UDP.** Estos siguen saliendo directamente.
- Al apagarlo restaura el proxy de Windows anterior

### Adaptadores: ajustes con vuelta atrás

- Dirección IP, puerta de enlace, DNS, MTU, métrica, opciones del controlador y protocolos en un solo lugar
- Muestra lo que va a cambiar antes de aplicarlo
- Después pregunta si la conexión sigue funcionando. Sin respuesta, restaura los valores anteriores a los 30 segundos.
- Con doble clic en un adaptador se ven los dispositivos de la red como malla o lista, con IP, MAC, fabricante y nombres propios
- El tipo de dispositivo solo aparece si lo indica el propio dispositivo o la FRITZ!Box, o si es inequívoco. Si no, lo defines tú.

### Además

<img src="img/es/widget.png" width="264" alt="Widget de escritorio con descarga y subida"> <img src="img/es/widget-dns.png" width="320" alt="Widget DNS con cuatro mosaicos: consultas DNS, bloqueadas, reglas de filtro y tiempo de respuesta">

Un pequeño widget en el escritorio muestra descarga y subida. También hay un icono junto al reloj, inicio automático y avisos de programas nuevos o cortes. Un segundo widget opcional muestra las cifras de la protección DNS en cuatro mosaicos.

NetMonitor se mantiene actualizado: descarga las versiones nuevas de GitHub, comprueba su firma y las instala en un momento tranquilo. Se puede desactivar.

### Idiomas

- Alemán, inglés, español, polaco, griego, francés, italiano, portugués, neerlandés, turco, checo, rumano y ruso
- Se elige en *Ajustes*; si no, NetMonitor sigue a Windows
- Paquetes de idioma propios: pon un archivo en la carpeta `lang`; las instrucciones están allí, en `README.txt`
- El instalador está en alemán. Los mensajes de Windows o de los controladores no se traducen.

## Requisitos del sistema

| | Mínimo | Recomendado |
|---|---|---|
| **Sistema operativo** | Windows 10 desde la versión 1809, 64 bits | Windows 11 o un Windows 10 actualizado, 64 bits |
| **Procesador** | 2 núcleos, x64 | 4 núcleos o más, sobre todo para el control de ancho de banda en líneas rápidas |
| **Memoria** | 4 GB | 8 GB o más |
| **Espacio libre en disco** | 300 MB | 500 MB |
| **Pantalla** | 1280 × 720 (ventana de al menos unos 1230 × 700) | 1920 × 1080 |
| **Derechos** | Administrador | Administrador |
| **Además** | [Npcap](https://npcap.com) | Npcap |

**De dónde salen los valores:** la versión de Windows, los 64 bits, el tamaño de ventana, los derechos de administrador y Npcap se deducen del programa y de Qt 6.10. El programa instalado ocupa unos 200 MB. Procesador y memoria son estimaciones; no se ha probado en PC modestos.

**Como referencia:** en un Ryzen 7 5800X3D con poco tráfico, NetMonitor usó unos 60 MB de memoria y menos del 2 % de un hilo del procesador. Con la ventana abierta fueron unos 230 MB.

## Instalación

1. Ejecuta `NetMonitor-Setup.exe`.
2. Si falta Npcap o está anticuado, el instalador descarga la versión actual de npcap.com, comprueba su firma e inicia el instalador de Npcap. Ese lo completas tú con unos clics; la edición gratuita no permite la instalación silenciosa. Sin Npcap no se capturan paquetes y por tanto faltan los volúmenes de datos.
3. Inicia NetMonitor y confirma la petición de administrador.

## Conviene saber

- **El bloqueo, el desvío y el control de ancho de banda solo actúan mientras NetMonitor está en marcha.** El cortafuegos de Windows sigue activo por su cuenta. La protección DNS es un servicio aparte y, si quieres, sigue filtrando sin NetMonitor.
- **Consumo de datos:** el test de velocidad, el de bufferbloat y la calibración gastan hasta 1 GB cada uno según la velocidad; el test de carga del test de estabilidad, varios GB en líneas rápidas. Las pruebas se reparten entre servidores de Hetzner, Cloudflare, FS IT-Systeme, Clouvider y CESNET.
- **Supervisión de la línea:** envía cada segundo un pequeño paquete de prueba a tu router y a 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) y 9.9.9.9 (Quad9), y se puede desactivar.
- **Prueba de DNS:** con la prueba externa, el servicio dnscheck.tools ve las direcciones de tus resolutores DNS e ipify.org ve tu IP pública. Solo empieza al pulsar el botón.
- **Datos guardados:** los ajustes y el historial están en tu PC, en `%APPDATA%\NetMonitor`. Las mediciones del test de estabilidad se borran a los 30 días; los resultados de la prueba de DNS no se guardan. Las contraseñas de proxy se guardan cifradas.
- **Red doméstica:** Al abrir la vista de dispositivos, NetMonitor consulta los de la propia red (ARP, Bonjour, UPnP, NetBIOS). Iniciar sesión en la FRITZ!Box es opcional y la contraseña se guarda cifrada en el PC. Si el router no indica la IP pública, NetMonitor pregunta a Cloudflare solo con tu permiso.
- **Protección DNS:** el servidor DNS elegido ve los nombres que consulta tu PC. Por defecto, el servicio descarga las listas de filtros de sus proveedores una vez al día; estos ven entonces tu dirección IP.
- **Actualizaciones y contactos:** Una vez al día NetMonitor pregunta a GitHub por una versión nueva. La lista de *Privacidad* se queda en tu PC, se borra a los 90 días y se puede desactivar. Si la *Protección contra amenazas* está activada, NetMonitor descarga dos listas de bloqueo públicas más o menos una vez al día; su proveedor ve entonces tu dirección IP.
- **Antivirus:** el control de ancho de banda y la redirección de programas que ignoran el proxy de Windows usan el controlador WinDivert. Algunos programas de protección lo bloquean.

## Componentes utilizados

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 o GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) y datos de AS de [Route Views](https://www.routeviews.org) (CC BY 4.0). El servicio DNS está escrito en Go y usa [dnsproxy](https://github.com/AdguardTeam/dnsproxy) de AdGuard (Apache 2.0). Las listas de filtros pertenecen a sus proveedores y solo se descargan al activarlo.

La lista de fabricantes procede del IEEE y los logotipos de [Simple Icons](https://simpleicons.org) (CC0). Todas las marcas pertenecen a sus titulares.
