El proceso de vulneración se documentó en el siguiente proceso:

1. Descarga de herramientas:

Verificamos con ‘pyhton --version’ que Python (código en el que se encuentra construido sqlmap) esté instalado en la computadora.
De acuerdo con la sugerencia del profesor, se usó la herramienta sqlmap, descagánola en la computadora usando comandos, la siguiente imagen muestra la ejecución del comando en CMD y el resultado de la instalación y actualización de sqlmap.

!(instalacion_sqlmap)[/evidencias/1.png]

Se realizó la descarga de wafw00f para identificar que WAF protege la página objetivo

!(instalacion_wafw00f)[/evidencias/2.png]

Se realizó la descarga de go y se comprobó en CMD, esto como paso previo a la instalación de Nuclei ejecutando comando en CMD

!(instalacion_nuclei)[/evidencias/3.png]

2. Búsqueda de página web

Buscamos páginas web en las que explícitamente se enviaran datos a través de un formulario, de forma similar a la página web creada para la presentación de las práctica 6, 7 y 8, con el fin de facilitar hacer una inyección sql. La página seleccionada fue justamente la página que permite acceder a información académica de los estudiantes de la universidad del Claustro de Sor Juana validando usuario y contraseña. El link de la página es el siguiente:

https://saecescijuc.com/saev3/

Escaneamos la página usando las tres herramientas antes mencionadas para conocer el nivel de seguridad de la página, primero probamos con sqlmap y verificar rápidamente si existían campos inyectables en el formulario. Usamos el comando:

sqlmap -u "https://saecescijuc.com/saev3/" --batch --forms --crawl=2

Este comando realiza lo siguiente:
• --batch: Este fragmento le indica a sqlmap que en vez de detenerse en cada pregunta del formulario para confirmar cada acción, se responde automáticamente (se observa en fragmentos donde existen [Y/N/C] opciones para continuar con la auditoría).
• --forms: Busca, analiza y prueba los campos de formularios HTML (como logins, búsquedas o registros) como posibles puntos de inyección.
• --crawl=2: Rastrea enlaces desde la URL objetivo hasta una profundidad de 2 para descubrir nuevas rutas y formularios.

Con el comando anterior pudimos realizar búsquedas más profundas en la seguridad y filtros de la página, los resultados arrojaron que ningún parámetro parece ser inyectable. En la siguiente imagen se muestra solo un fragmento del resultado, pues es un texto largo.

!(sqlmap)[/evidencias/4.png]

En los resultados no se encontró ninguna vulnerabilidad muy evidente ni parámetros no inyectables, usamos wafw00f para saber si es que esta página estaba protegida por un WAF que impidiera el paso de SQLi desde sqlamp, usamos el comando:

wafw00f -a -v https://saecescijuc.com/saev3/login

Este comando realiza lo siguiente:
-a Busca todos los WAF que podrían estar protegiendo una página web en lugar de detenerse en el primero que encuentra.
-v Nos da información detallada de los resultados, incluso es posible usar -vvv para obtener mejores reportes, para este caso solo se usó el primer nivel.

El uso del anterior comando nos reveló que según wafw00f, la página parecía no estar protegida por un WAF, lo que no quiere decir que no exista uno en modo "stealth" o que automáticamente sea vulnerable por este simple hecho, por lo que continuamos la auditoría usando Nuclei; el resultado del análisis con wafw00f se muestra en la siguiente imagen adjunta.

!(wafw00f)[/evidencias/5.png]

Después de concluir la prueba con wafw00ll, probamos la seguridad con Nuclei usando el siguiente comando:

nuclei -u https://saecescijuc.com/saev3/ -rl 20 -o salida.txt

!(Nuclei)[/evidencias/6.png]

Durante el análisis, se obtuvieron 49 coincidencias que correspondían a niveles de severidad "info" y "low", los cuales también nos dieron pistas sobre aspectos vulnerables de la página, aunque no explotables fácilmente. Dentro del texto detectamos la siguiente línea:



* \[git-config] \[http] \[medium] https://saecescijuc.com/saev3/.git/config


!(Vulnerabilidad)\[/evidencias/7.png]

La línea resalta por tener una advertencia de nivel medio, al consultar con una IA el significado de la línea, averiguamos que la plantilla "git-config" de nuclei detecta que el archivo .git/config del servidor es accesible públicamente por HTTP. Ese archivo forma parte del directorio .git/, donde Git almacena todo el repositorio de la aplicación, es decir: código fuente, historial de commits, ramas y objetos. Si bien no otorga ejecución de código ni control inmediato del servidor, sí constituye una filtración de información sensible que podría facilitar que un atacante explote otros puntos débiles con métodos de pentest más avanzados.

Para confirmar que esta señal de riesgo medio fuera una vulnerabilidad explotable, accedimos mediante la URL.

https://saecescijuc.com/saev3/.git/config

Al mostrarse el contenido del archivo de configuración de Git, confirmamos que el directorio .git/ completo estaba disponible completamente, incluyendo los archivos clave para reconstruir el repositorio:

https://saecescijuc.com/saev3/.git/HEAD

https://saecescijuc.com/saev3/.git/index

https://saecescijuc.com/saev3/.git/logs/HEAD

https://saecescijuc.com/saev3/.git/objects/

Hicimos uso de git-dumper ara poder extraer el repositorio y resconstruirlo de forma local en la computadora, lo descargamos con el siguiente comando lo clonamos con el segundo comando:



* pip install git-dumper
* git-dumper https://saecescijuc.com/saev3/.git/./dump



Teniendo el repositorio clonado de forma local, encargamos a una IA la búsqueda de credenciales de la base de datos  (usuario/contraseña de MySQL en todos los archivos), llaves de API, tokens, secretos de sesión, contraseñas viejas que se "borraron" en un commit posterior pero siguen en el historial, rutas internas, lógica de la app y endpoints ocultos que pudieran sernos útiles para extraer información, además el scan registro MySQL abierto en el puerto 3306.

Durante el escaneo de los archivos, la IA logró detectar vulnerabilidadades serias, que enlistamos a continuación:
Durante el escaneo de los archivos, la IA logró detectar vulnerabilidades serias, que entistamos a continuación:
* Vulnerabilidad de riesgo medio en app\\Controllers\\Funciones\\Mail.php (líneas 51-83):
Expone la infraestructura de correo: el servidor SMTP "preinscripcion. cescijuc. com", el puerto, y la cuenta
"no. responder@preinscripcion.cescijuc.com". La contraseña aquí sí viene de env(), pero revelar un usuario y servidor
válidos facilita ataques dirigidos o de fuerza bruta contra esa cuenta.
* Vulnerabilidad grave en app\\Controllers\\Funciones\\HubSpot.php (líneas 9-16):
Hay un bloque de comentarios con credenciales reales hardcodeadas detectadas por la IA: la cuenta "no-
responder@preinscripcion.cescijuc.com"
, su contraseña en texto plano, el servidor y el puerto, lo que nos dió acceso
directo a la cuenta de correo institucional, esto es especialmente peligroso para la universidad CESIJUC, porque un atacante podría enviar correos suplantando a la institución y, posiblemente, leer el buzón y que en este se encuentren
contraseñas o información personal sobre alumnos y docentes. 
