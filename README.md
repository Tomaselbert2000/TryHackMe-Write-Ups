# 🛡️ Portfolio de Ciberseguridad & CTF Write-ups

¡Hola! Te doy la bienvenida a mi repositorio personal. Aquí documento de forma detallada y reproducible mis resoluciones de máquinas, prácticas de laboratorio y apuntes sobre seguridad informática, con el objetivo de mostrar mi progreso real en pentesting y hacking ético.

## Sobre mí

Soy Tomas, estudiante de Desarrollo de Aplicaciones y un apasionado por la ciberseguridad. En este espacio busco combinar mi base en programación (Java, Kotlin, Python) y bases de datos con el hacking ético. Mis enfoques principales actuales son el pentesting web, el análisis de infraestructura de red y la automatización de herramientas de seguridad.

## Metodología

Cada write-up sigue un flujo de trabajo estándar: **reconocimiento** (nmap, enumeración de servicios) → **enumeración** (directorios web, usuarios, servicios expuestos) → **explotación del vector inicial** → **escalada de privilegios** → **post-explotación** (limpieza de huellas, persistencia cuando aplica). El objetivo es que cada resolución sea reproducible paso a paso, no solo un resumen del resultado.

## 📂 Índice de Salas Completadas

Las máquinas están agrupadas por su vector de ataque principal, para que el índice funcione como catálogo de habilidades.

### Web — CMS, RCE, SSRF, IDOR

| Sala / Máquina | Dificultad | Conceptos Clave Aplicados | Enlace al Write-up |
| :--- | :--- | :--- | :--- |
| **Lazy Admin** | Fácil | Enumeración web, SweetRice CMS, MySQL, Enumeración de directorios | [📄 Leer Write-up](./Lazy_Admin/Lazy_Admin.md) |
| **Team** | Fácil | Enumeración de directorios, Path Traversal, FTP, Explotación de Cronjobs | [📄 Leer Write-up](./Team/Team.md) |
| **IDE** | Fácil | Escaneo de puertos, enumeración, RCE, FTP | [📄 Leer Write-up](./IDE/IDE.md) |
| **mKingdom** | Fácil | Enumeración de directorios, Concrete5 CMS, envenenamiento de DNS, vulnerabilidad de tareas programadas | [📄 Leer Write-up](./mKingdom/mKingdom.md) |
| **Publisher** | Fácil | Enumeración de directorios, SPIP, RCE, App Armor | [📄 Leer Write-up](./Publisher/Publisher.md) |
| **Blueprint** | Fácil | Enumeración de directorios, osCommerce, uso de PoC, explotación de RCE, crackeo de hashes | [📄 Leer Write-up](./Blueprint/Blueprint.md) |
| **Silver Platter** | Fácil | Enumeración de directorios, Silverpeas OSS, vulnerabilidad IDOR, movimiento lateral | [📄 Leer Write-up](./Silver_Platter/Silver_Platter.md) |
| **Fools Mate** | Fácil | Escaneo de puertos, enumeración de directorios, OWASP Zap ByPass | [📄 Leer Write-up](./Fools_Mate/Fools_Mate.md) |
| **Creative** | Fácil | Enumeración de subdominios, SSRF, crackeo de passphrase, librerías compartidas, abuso de variables de entorno | [📄 Leer Write-up](./Creative/Creative.md) |
| **Billing** | Fácil | Command injection en MagnusBilling (CVE-2023-30258), Asterisk PBX, escalada vía AMI | [📄 Leer Write-up](./Billing/Billing.md) |
| **Whiterose** | Fácil | IDOR, SSTI en EJS (RCE), CVE-2023-22809 (sudoedit), escalada vía sudoers | [📄 Leer Write-up](./Whiterose/Whiterose.md) |

### Credenciales & Cripto — Esteganografía, Hashes, Fuerza Bruta

| Sala / Máquina | Dificultad | Conceptos Clave Aplicados | Enlace al Write-up |
| :--- | :--- | :--- | :--- |
| **Easy Peasy** | Fácil | Enumeración de directorios, esteganografía, crackeo de hashes, ataque a Cronjobs | [📄 Leer Write-up](./Easy_Peasy/Easy_Peasy.md) |
| **Agent Sudo** | Fácil | Esteganografía, crackeo de hashes, ataque de fuerza bruta, vulnerabilidad sudo | [📄 Leer Write-up](./Agent_Sudo/Agent_Sudo.md) |
| **Brute It** | Fácil | Crackeo de hashes, ataque de fuerza bruta, vulnerabilidad cat | [📄 Leer Write-up](./Brute_It/Brute_It.md) |

### Active Directory — Kerberos, SMB

| Sala / Máquina | Dificultad | Conceptos Clave Aplicados | Enlace al Write-up |
| :--- | :--- | :--- | :--- |
| **Soupedecode 01** | Fácil | Kerberos, SMB, Active Directory, crackeo de hashes | [📄 Leer Write-up](./Soupedecode_01/Soupedecode.md) |

*(Nota: Este índice se actualiza a medida que completo nuevos laboratorios).*

## 🛠️ Entorno y Herramientas Frecuentes

**Sistemas Operativos:** Kali Linux, Debian

**Reconocimiento & Enumeración:**

![Nmap](https://img.shields.io/badge/Nmap-4682B4?style=flat-square)
![Gobuster](https://img.shields.io/badge/Gobuster-8A2BE2?style=flat-square)
![FFUF](https://img.shields.io/badge/FFUF-FF6B35?style=flat-square)

**Análisis Web & Explotación:**

![Burp Suite](https://img.shields.io/badge/Burp%20Suite-FF6600?style=flat-square)
![Hydra](https://img.shields.io/badge/Hydra-E3524F?style=flat-square)
![Pwntools](https://img.shields.io/badge/Pwntools-CC0000?style=flat-square)

*Creación de scripts propios en Python para automatizar enumeración y explotación.*

**Bases de Datos:** SQL Server, T-SQL

## 📬 Contacto

* [Perfil de TryHackMe](https://tryhackme.com/p/Tomaselbert2000)
* [LinkedIn](https://www.linkedin.com/in/tom%C3%A1s-gabriel-elbert-a71a29329/)
* [GitHub](https://github.com/Tomaselbert2000)
