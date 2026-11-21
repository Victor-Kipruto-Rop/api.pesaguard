# Nginx configuration

Install `infra/nginx/pesaguard-api.conf` as:

`/etc/nginx/sites-available/api.pesaguard.co.ke`

Enable it by symlinking to `/etc/nginx/sites-enabled/api.pesaguard.co.ke`.

The configuration redirects HTTP to HTTPS, terminates TLS, applies security headers and rate
limiting, and proxies to loopback port `5001`. Obtain certificates with:

`sudo certbot --nginx -d api.pesaguard.co.ke`

Validate and reload:

`sudo nginx -t && sudo systemctl reload nginx`

Enable renewal:

`sudo systemctl enable --now certbot.timer`
