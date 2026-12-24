# Phuong an du phong: Chay Lab bang Docker Compose

Neu ban da cai **Docker Desktop** (hoac Docker Engine tren Linux), ban co the dung toan bo he thong chi voi 1 lenh:

```bash
cd docker
docker compose up -d --build
```

Sau khi container khoi dong (~30 giay), 2 file `client1.ovpn` va `client2.ovpn` se tu dong xuat hien trong thu muc `docker/clients/`.

## Thu hoi chung chi (CRL) trong Docker
```bash
docker exec -it techcorp-openvpn-gw bash -c "cd /etc/openvpn/server/easy-rsa && EASYRSA_BATCH=1 ./easyrsa revoke client2 && ./easyrsa gen-crl && cp pki/crl.pem /etc/openvpn/server/crl.pem && chmod 644 /etc/openvpn/server/crl.pem"
```

## Dung va don dep
```bash
docker compose down
```
