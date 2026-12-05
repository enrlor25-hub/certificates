#!/bin/bash

# Genera el par criptográfico y el certificado de clave pública de la autoridad raíz.
# Establece:
# - sha3-256 como algoritmo para generar la firma contenida en el certificado de clave pública
# - 10 años (3650 días) como plazo de validez del par criptográfico
# - utf-8 como charset con el que se codifican los datos del sujeto 
# La clave privada del par criptográfico no queda protegida por contraseña.
openssl req \
-new -nodes -x509 -sha3-256 -days 3650 -utf8 \
-newkey rsa:8192 -keyout root-ca/private/_root-ca.key -out root-ca/root-cert/root-ca.crt \
-subj "/C=ES/ST=CFN\/NFK/L=Pamplona\/Iruña/O=AC RAIZ FFMT-CMR/OU=FFMT-CMR/CN=AC RAIZ FFMT-CMR 190041"

# Se protege la clave privada mediante encriptado basado en contraseña.
# En la práctica, es equivalente a tener la clave guardada en un keystore.
openssl pkey -aes256 -in root-ca/private/_root-ca.key -out root-ca/private/root-ca.key -passout pass:laboPS2627

# Se elimina archivo con clave privada desprotegida.
rm root-ca/private/_root-ca.key
