1. Install `caddy` using the [official documentation](https://caddyserver.com/docs/install#debian-ubuntu-raspbian)
2. Edit the Caddyfile
```
sudo nano /etc/caddy/Caddyfile
```
3. Add the following
```
# where example.com is your base domain
# 127.0.0.1 is your host. It can be the IP of the docker container.
cyberbro.example.com {
        reverse_proxy http://127.0.0.1:5000
        header {
            Access-Control-Allow-Origin https://cyberbro.example.com # be very careful, you can put * at your own risk.
        }
}
```
4. Reload the configuration
```
sudo systemctl reload caddy
```
or 
```
sudo service caddy reload
```

5. Access https://cyberbro.example.com (with an automatic Let's Encrypt certificate), that's great with `caddy`

!!! warning
    Cyberbro has **no built-in authentication or authorization**, and a reverse proxy or WAF alone is **not** a substitute for authentication.
    Do not expose Cyberbro to untrusted networks or the public Internet without placing external authentication and access controls in front of **all** routes — for example, Cloudflare Access, Authelia, Authentik, Caddy's `basic_auth`, or a VPN with IP allowlisting.
    When running Caddy and Docker on the same host, bind Cyberbro's published port to loopback (`"127.0.0.1:${HOST_PORT:-5000}:${FLASK_PORT:-5000}"`) so it cannot be reached directly around Caddy.
    See [Security and access control](../quick-start/Advanced-options-for-deployment.md#security-and-access-control) for full deployment guidance.