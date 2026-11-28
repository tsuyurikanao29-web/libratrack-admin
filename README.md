# LibraTrack Admin

Web-based library management system para sa admin. Gawa sa Java at HTML/CSS/JavaScript.

## Pagpapatakbo sa sariling computer

1. Kailangan ang JDK 11 o mas bago.
2. Itakda ang admin password: `$env:ADMIN_PASSWORD="palitan-mo"` (PowerShell) o `export ADMIN_PASSWORD="palitan-mo"` (macOS/Linux).
3. Patakbuhin: `java LibraTrackServer.java`
4. Buksan: http://localhost:8080/login.html

Ang admin account ay ginagawa lang kapag wala pang `users.csv`.

## Deployment

Environment variables:
- `ADMIN_PASSWORD` (kailangan sa unang takbo)
- `PORT` (opsyonal, default 8080)
- `COOKIE_SECURE` (set sa `true` kapag may HTTPS)

## Paalala

Huwag i-commit ang `.csv` files. Sakop ng Data Privacy Act of 2012 (RA 10173) ang personal na data ng estudyante.
