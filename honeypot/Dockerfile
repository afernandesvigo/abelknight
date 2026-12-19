# AbelKnight honeypot: exactly the web measured in the preprint (web v11). Python standard library only.
FROM python:3.12-slim
WORKDIR /obj
COPY app11.py v5_trampas.py v6_trampas.py v9_diag.py ngx_copia.json /obj/
ENV REGISTRO_DIR=/registro PI_TRAMPA=0
RUN mkdir -p /registro
EXPOSE 80 8000
CMD ["python", "/obj/app11.py"]
