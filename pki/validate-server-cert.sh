#!/bin/bash

# Genera el par criptográfico para el servidor de ordenación.
openssl req \
-new -nodes -sha-256 -utf8 \
-newkey rsa:4096 -keyout server/valide.key -out server/valide.csr \
-subj "/C=ES/ST=CFN\/NFK/L=Pamplona\/Iruña/O=UPNA\/NUP/OU=UPNA\/NUP Servicio de validacion/CN=UPNA\/NUP Valide 190041"

# Genera el certificado de clave pública a partir de la solicitud (csr)
# generado previamente y firma ese certificado con la clave privada de CA.
openssl x509 \
-req -sha-256 -days 730 \
-CA root-ca/root-cert/root-ca.crt -CAkey ./root-ca/private/root-ca.key -passin pass:laboPS2627 -CAcreateserial \
-in server/valide.csr -out server/valide.crt \
-extfile v3.ext

# Combina certificado y clave privada del servidor. El resultado
# de la combinación se debe almacenar en el keystore del servidor.
openssl pkcs12 -export \
-in server/valide.crt -inkey server/valide.key -certfile root-ca/root-cert/root-ca.crt \
-name 'valide' -passout pass:laboPS2627 -out ../keystores/server/valide.keystore
