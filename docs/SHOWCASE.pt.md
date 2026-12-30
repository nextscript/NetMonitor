# NetMonitor

[Deutsch](SHOWCASE.de.md) · [English](SHOWCASE.en.md) · [Español](SHOWCASE.es.md) · [Polski](SHOWCASE.pl.md) · [Ελληνικά](SHOWCASE.el.md) · [Français](SHOWCASE.fr.md) · [Italiano](SHOWCASE.it.md) · **Português** · [Nederlands](SHOWCASE.nl.md) · [Türkçe](SHOWCASE.tr.md) · [Čeština](SHOWCASE.cs.md) · [Română](SHOWCASE.ro.md) · [Русский](SHOWCASE.ru.md)

O NetMonitor mostra que programas do teu PC com Windows estão a comunicar e com quem, e deixa-te intervir: bloquear, desviar, travar, medir. É um programa de secretária nativo (C++ e Qt 6) para Windows 10 e 11, versão 1.0. A interface existe em 13 línguas.

![Vista de rede: o PC no centro, à volta os programas e os seus destinos](img/pt/netz.png)
*A vista de rede. Os pontos em movimento seguem o tráfego medido. As ligações e os valores na imagem são exemplos.*

## Para quem é?

**Adequado para**

- **Curiosos e cautelosos** que querem saber para onde cada programa comunica e que os novos perguntem antes de ir à Internet.
- **Jogadores e quem faz muitas chamadas**, quando uma transferência faz subir o ping.
- **Quem tem uma linha instável** e quer descobrir se a culpa é do cabo, do router ou do operador.
- **Interessados em tecnologia** que querem ajustar adaptadores, DNS, MTU e valores TCP num só sítio.

**Menos adequado para**

- **Empresas com muitos PC:** não há gestão central.
- **Controlar toda a rede doméstica:** O NetMonitor mostra os dispositivos da rede, mas só mede e limita o PC em que funciona.
- **Substituir um antivírus:** não deteta software malicioso.
- **PC sem direitos de administrador:** o programa pede-os ao arrancar.

## O que faz

### Rede: ver o que se passa

- Todas as ligações por programa, em gráfico animado e em tabela
- De cada ligação: destino, serviço, local aproximado, operador e volume de dados
- Filtros para Internet, rede doméstica, ligações de entrada e ativas, mais uma pesquisa
- Vista própria para pacotes individuais
- Caminho da ligação com um clique: rota do Windows e estações intermédias até à outra ponta, medidas com poucos pacotes ICMP. Os destinos bloqueados e o destino atrás de um proxy nunca são consultados.
- Com o botão direito na lista ou no gráfico: pausar (também por 5, 15 ou 60 minutos), bloquear, desligar ou desviar

Os locais vêm de uma base de dados incluída. Nada é consultado na Internet para isso.

### Firewall: os programas novos perguntam primeiro

<img src="img/pt/nachfrage.png" width="430" alt="Pergunta: curl.exe quer aceder à Internet">

- Os programas desconhecidos ficam bloqueados até responderes: *Permitir*, *Só desta vez* ou *Bloquear*
- Se um programa permitido mudar de sítio, por exemplo ao ser reinstalado noutra unidade, a permissão continua válida. É reconhecido pelo conteúdo ou pelo nome e pela assinatura válida do fabricante
- Regras próprias para programas, endereços e portas, com prazo se quiseres
- Abrir portas, se quiseres só para a rede doméstica
- Bloquear ligações TCP de entrada com uma caixa de seleção
- *Bloquear tudo* desliga logo o PC da rede
- Bloquear países inteiros e operadores de rede, com exceções para programas e endereços
- Vista *Privacidade*: que programa fala com que serviço e com que regularidade; os serviços conhecidos de publicidade e estatísticas estão assinalados
- *Proteção contra ameaças*: registar ou bloquear ligações a intervalos de endereços de listas de bloqueio públicas, com exceções; desligada de origem
- Exportar e importar regras ou voltar a versões anteriores

No primeiro arranque, os programas que estiverem em linha no primeiro minuto contam como permitidos. Os serviços essenciais do Windows e as ligações à rede doméstica saem sem perguntar.

### DNS e bloqueador: bloquear anúncios em todo o PC

![Painel da proteção DNS com consultas, bloqueios e servidores ativos](img/pt/dns.png)
*O painel da proteção DNS, aqui com valores de exemplo.*

- Um serviço próprio do Windows responde às consultas DNS de todo o PC e bloqueia publicidade, rastreio e domínios perigosos segundo listas de filtros (HaGeZi, OISD, AdGuard, StevenBlack ou próprias)
- Servidores DNS de um catálogo ou introduzidos à mão, também encriptados por DoH, DoT, DoQ e DNSCrypt, com medição de velocidade e mudança automática em caso de falha
- **Adaptativo – baixa latência**, recomendado para ligações normais: prefere servidores DNS rápidos e estáveis e só consulta um segundo quando o primeiro está invulgarmente lento
- **Adaptativo Plus – ligações instáveis**, recomendado em caso de quebras frequentes ou perda de pacotes: ajudam até três servidores DNS e os tempos de espera adaptam-se. Numa ligação estável não traz vantagem mensurável.
- Regras próprias em texto com a sintaxe AdGuard, listas de bloqueio e de permissão, respostas DNS fixas para nomes específicos e um teste que mostra que regra se aplica e porquê
- Histórico de consultas e resumo por programa, na medida em que o Windows revele o programa. Guardado só no teu PC, pode ser desligado.
- Se quiseres, imposta a todos os programas e browsers: os servidores DNS alheios conhecidos ficam então bloqueados enquanto o NetMonitor estiver a correr
- Contorna a deteção de bloqueadores de muitos sites: os servidores que só procuram um bloqueador continuam acessíveis, e assim o bild.de, por exemplo, já não redireciona. Pode ser desligado ou reforçado
- Cache com pré-carregamento, SafeSearch e partilha com outros dispositivos da rede doméstica
- Ajustáveis: modo de bloqueio (padrão, IP nulo, NXDOMAIN, REFUSED ou IP próprio), limites de TTL, cache otimista, tempo limite, servidores DNS de arranque e limite de consultas
- Definições, listas de bloqueio, listas de permissão e regras próprias podem ser exportadas para um `adblock.json` legível, editadas e importadas de novo
- API para painéis como o [Homarr](https://homarr.dev/docs/integrations/adguard-home/): adiciona-a lá como integração «AdGuard Home» para ver os números do bloqueador e pausá-lo. Desativada de origem; o nome de utilizador e a palavra-passe escolhem-se nas definições de DNS
- Desligada de origem. Ao desligar, o Windows recupera o servidor DNS antigo.

**Limites:** um filtro DNS só bloqueia domínios inteiros. Os anúncios nos vídeos do YouTube vêm dos mesmos servidores que os vídeos e ficam. O número de bloqueios conta consultas DNS, não anúncios. Um fornecedor DNS fixado no browser tem de ser desligado lá.

![Separador de regras próprias com um campo de texto e regras a cores](img/pt/dns-regeln.png)
*Regras próprias, uma por linha.*

### Linha: repartir a largura de banda

![Controlo da largura de banda com transferência e envio](img/pt/bandbreite.png)
*Controlo da largura de banda, aqui com valores de exemplo.*

- Reparte a linha de forma justa entre os programas e mantém as filas curtas (segundo os métodos CAKE e FQ-CoDel)
- Por programa: velocidade máxima, mínimo garantido e prioridade
- Opcional e automático: prioridade para jogos em execução e envio reservado para o OBS e outros programas de streaming
- Mede a capacidade da linha com um botão
- Baixa a velocidade sozinho quando os tempos de resposta sobem sob carga
- Não mexe no tráfego da rede doméstica

### Linha: monitorizar e testar

![Monitorização da linha com ping, jitter e perda de pacotes](img/pt/leitung.png)
*Medição contínua até ao router e à Internet, aqui com valores de exemplo.*

- Ping, jitter e perda de pacotes a cada segundo, em separado para router e Internet
- Teste de bufferbloat com nota de A+ a F: quão lenta fica a linha em plena carga? Assinala também picos breves (P95).
- Histórico até 12 meses, com os programas que mais gastam
- Reconhece chamadas de voz e vídeo (Discord, Teams, Zoom, TeamSpeak …) e a sua perda de pacotes
- Encontra o tamanho certo dos pacotes (MTU) e ajusta valores TCP. Os valores TCP originais podem ser repostos.
- Vista semanal das horas em que a ligação é má
- Limites de dados por programa por dia, semana e mês, com aviso e bloqueio opcional
- Painel FritzBOX com o débito em direto de toda a ligação, estado da Internet, teste de ligação e histórico do endereço IP público

### Linha: teste de estabilidade

![Teste de estabilidade com o router e dois destinos na Internet](img/pt/stabilitaet.png)
*Tempos de resposta do router e da Internet comparados, aqui com valores de exemplo. Cada ponto na linha é um pedido real.*

- Mede vários destinos ao mesmo tempo, durante 1 a 60 minutos ou até parares, a cada 0,25 a 5 segundos
- Mostra mediana, P95, variação e pedidos sem resposta, e reconhece se uma falha está no router ou depois dele
- Teste de carga opcional: quanto sobem os tempos de resposta com transferência e envio no máximo?
- Medições avançadas opcionais: P99, distribuição, taxa de sucesso, tempo entre quebras, pior minuto, tendência e recuperação após carga. Também em CSV ou `.cbor.zst`.
- Também mede o tempo de resposta HTTPS de um servidor teu. Basta um endereço que responda com o estado 204.
- Exportação em CSV e `.cbor.zst`, anónima se quiseres

### Diagnóstico: encontrar a falha

![Vista Wi-Fi com intensidade do sinal e ocupação dos canais](img/pt/wlan.png)
*Vista Wi-Fi, aqui com valores de exemplo.*

| Ferramenta | Responde à pergunta |
|---|---|
| Teste de velocidade | Quão rápida é a linha, e como era antes? |
| DNS | Que servidor DNS responde mais depressa? |
| Teste de DNS | Que servidores DNS vê a Internet, e detetam respostas falsificadas? |
| Rota (traceroute, MTR) | Em que etapa se perdem pacotes? Exportação em CSV. |
| Wi-Fi | Como está o sinal e que canal está livre? |
| Verificar adaptador | Há algo errado com a ligação, o DNS, o tamanho dos pacotes ou o cabo? |
| Quebras | Quando caiu a linha, e foi o router ou o operador? |
| Sockets | Que programa mantém que ligação aberta, e em que estado TCP? |
| Picos de carga | Há picos de poucos milissegundos que nenhum indicador por segundo mostra? Uma medição fina encontra também picos de latência e possíveis microquebras. |

### Diagnóstico: teste de DNS

![Teste de DNS com os resolvedores observados e a verificação DNSSEC](img/pt/dnstest.png)
*O teste de DNS, aqui com valores de exemplo.*

- Mostra os servidores DNS definidos em cada adaptador e os resolvedores que um servidor de teste na Internet vê de facto
- Se quiseres, compara-os com os fornecedores que esperas. Assim nota-se quando o DNS contorna a VPN.
- Verifica com respostas válidas e propositadamente incorretas se o DNSSEC funciona
- O modo *Local* só verifica se os servidores DNS da tua rede doméstica respondem e não envia nada para a Internet. As exportações podem ser mascaradas.

### Desvio: proxies por programa ou domínio

- Envia programas ou domínios por proxies SOCKS5 ou HTTP, por exemplo por um serviço Tor em execução
- Funciona com programas que respeitam o proxy do Windows e, se quiseres, também com os que o ignoram
- **Não se aplica a jogos nem a tráfego UDP.** Estes continuam a sair diretamente.
- Ao desligar, repõe o proxy anterior do Windows

### Adaptadores: definições com caminho de volta

- Endereço IP, gateway, DNS, MTU, métrica, opções do controlador e protocolos num só sítio
- Mostra o que vai mudar antes de aplicar
- Depois pergunta se a ligação ainda funciona. Sem resposta, repõe os valores antigos ao fim de 30 segundos.
- Um duplo clique num adaptador mostra os dispositivos da rede em malha ou lista, com IP, MAC, fabricante e nomes próprios
- O tipo de dispositivo só aparece se o dispositivo ou a FRITZ!Box o indicar ou se for inequívoco. Caso contrário, é definido por si.

### E ainda

<img src="img/pt/widget.png" width="264" alt="Widget de secretária com transferência e envio"> <img src="img/pt/widget-dns.png" width="320" alt="Widget DNS com quatro mosaicos: consultas DNS, bloqueadas, regras de filtro e tempo de resposta">

Um pequeno widget na secretária mostra transferência e envio. Há também um ícone junto ao relógio, arranque automático e avisos de programas novos ou quebras. Um segundo widget opcional mostra os números da proteção DNS em quatro mosaicos.

O NetMonitor mantém-se atualizado: transfere novas versões do GitHub, verifica a sua assinatura e instala-as num momento calmo. Pode ser desligado.

### Línguas

- Alemão, inglês, espanhol, polaco, grego, francês, italiano, português, neerlandês, turco, checo, romeno e russo
- Escolhe-se em *Definições*; caso contrário, o NetMonitor segue o Windows
- Pacotes de língua próprios: põe um ficheiro na pasta `lang`; as instruções estão lá, em `README.txt`
- O instalador está em alemão. As mensagens do Windows ou dos controladores não são traduzidas.

## Requisitos do sistema

| | Mínimo | Recomendado |
|---|---|---|
| **Sistema operativo** | Windows 10 a partir da versão 1809, 64 bits | Windows 11 ou Windows 10 atualizado, 64 bits |
| **Processador** | 2 núcleos, x64 | 4 núcleos ou mais, sobretudo para o controlo da largura de banda em linhas rápidas |
| **Memória** | 4 GB | 8 GB ou mais |
| **Espaço livre em disco** | 300 MB | 500 MB |
| **Ecrã** | 1280 × 720 (janela de pelo menos cerca de 1230 × 700) | 1920 × 1080 |
| **Direitos** | Administrador | Administrador |
| **Também necessário** | [Npcap](https://npcap.com) | Npcap |

**De onde vêm os valores:** a versão do Windows, os 64 bits, o tamanho da janela, os direitos de administrador e o Npcap resultam do programa e do Qt 6.10. O programa instalado ocupa cerca de 200 MB. Processador e memória são estimativas; não foi testado em PC fracos.

**Para referência:** num Ryzen 7 5800X3D com pouco tráfego, o NetMonitor usou cerca de 60 MB de memória e menos de 2 % de uma thread do processador. Com a janela aberta foram cerca de 230 MB.

## Instalação

1. Executa `NetMonitor-Setup.exe`.
2. Se o Npcap faltar ou estiver desatualizado, o instalador descarrega a versão atual de npcap.com, verifica a assinatura e inicia o instalador do Npcap. Aí bastam alguns cliques; a edição gratuita não permite instalação silenciosa. Sem o Npcap faltam os pacotes capturados e, por isso, os volumes de dados.
3. Inicia o NetMonitor e confirma o pedido de administrador.

## Bom saber

- **Bloqueio, desvio e controlo da largura de banda só atuam enquanto o NetMonitor está a correr.** A firewall do Windows continua ativa por si. A proteção DNS é um serviço à parte e, se quiseres, continua a filtrar sem o NetMonitor.
- **Consumo de dados:** o teste de velocidade, o teste de bufferbloat e a calibração gastam até 1 GB conforme a velocidade, e o teste de carga do teste de estabilidade vários GB em linhas rápidas. Os testes repartem-se por servidores da Hetzner, Cloudflare, FS IT-Systeme, Clouvider e CESNET.
- **Monitorização da linha:** envia a cada segundo um pequeno pacote de teste ao teu router e a 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) e 9.9.9.9 (Quad9) e pode ser desligada.
- **Teste de DNS:** com o teste externo, o serviço dnscheck.tools vê os endereços dos teus resolvedores DNS e o ipify.org vê o teu IP público. Só começa quando carregas no botão.
- **Dados guardados:** definições e histórico ficam no teu PC em `%APPDATA%\NetMonitor`. As medições do teste de estabilidade são apagadas ao fim de 30 dias; os resultados do teste de DNS não são guardados. As palavras-passe dos proxies são guardadas cifradas.
- **Rede doméstica:** Ao abrir a vista de dispositivos, o NetMonitor consulta os da própria rede (ARP, Bonjour, UPnP, NetBIOS). O início de sessão na FRITZ!Box é opcional e a palavra-passe fica cifrada no PC. Se o router não indicar o IP público, o NetMonitor só pergunta à Cloudflare com o seu consentimento.
- **Proteção DNS:** o servidor DNS escolhido vê os nomes que o teu PC consulta. Por predefinição, o serviço transfere as listas de filtros dos seus fornecedores uma vez por dia; estes veem então o teu endereço IP.
- **Atualizações e contactos:** Uma vez por dia, o NetMonitor pergunta ao GitHub por uma nova versão. A lista em *Privacidade* fica no seu PC, é apagada após 90 dias e pode ser desligada. Com a *Proteção contra ameaças* ligada, o NetMonitor descarrega cerca de uma vez por dia duas listas de bloqueio públicas; o fornecedor vê então o teu endereço IP.
- **Antivírus:** o controlo da largura de banda e o redirecionamento de programas que ignoram o proxy do Windows usam o controlador WinDivert. Alguns programas de proteção bloqueiam-no.

## Componentes usados

Qt 6, [Npcap](https://npcap.com), WinDivert (LGPL v3 ou GPL v2), [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0) e dados AS de [Route Views](https://www.routeviews.org) (CC BY 4.0). O serviço DNS está escrito em Go e usa o [dnsproxy](https://github.com/AdguardTeam/dnsproxy) da AdGuard (Apache 2.0). As listas de filtros pertencem aos seus fornecedores e só são transferidas ao ligar.

A lista de fabricantes vem do IEEE, os logótipos do [Simple Icons](https://simpleicons.org) (CC0). Todas as marcas pertencem aos seus titulares.
