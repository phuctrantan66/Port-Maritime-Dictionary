Put your TLS certificate files here to serve the app over HTTPS:

- `cert.pem`: public certificate chain
- `key.pem`: private key

When both files exist, `server.py` enables HTTPS automatically.

For local testing, generate a self-signed certificate from the project root:

```bash
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout src/cert/key.pem \
  -out src/cert/cert.pem \
  -config src/cert/localhost-openssl.cnf \
  -extensions v3_req
chmod 600 src/cert/key.pem
```

The generated certificate is valid for `localhost` and `127.0.0.1`. Browsers
will show a trust warning unless you add the certificate to your local trust
store.
