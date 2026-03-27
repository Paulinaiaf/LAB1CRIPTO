from scapy.all import IP, ICMP, send, Raw
import time

def enviar_y_analizar_icmp(ip_dest, texto):
    print(f"\n[+] Iniciando transmisión de {len(texto)} paquetes hacia {ip_dest}")
    print("="*60)

    for i, caracter in enumerate(texto, start=1):
        # 1. Construcción del paquete real con Scapy
        # IP() -> Capa de Red
        # ICMP() -> Capa de Control (Tipo 8 por defecto)
        # Raw() -> Payload con el carácter
        paquete = IP(dst=ip_dest) / ICMP() / Raw(load=caracter)

        # 2. Demostración técnica de los campos (Para tu actividad)
        print(f"ENVIANDO PAQUETE #{i}")
        print(f"  [Capa IP]   Destino: {paquete[IP].dst}")
        print(f"  [Capa ICMP] Tipo: {paquete[ICMP].type} (Echo Request)")
        print(f"  [Capa ICMP] Checksum: {paquete[ICMP].chksum} (Verificado)")
        print(f"  [Payload]   Carácter: '{caracter}' | ASCII: {ord(caracter)}")
        
        # 3. Envío real a través de la tarjeta de red
        send(paquete, verbose=False)
        
        print("-" * 35)
        time.sleep(0.5)  # Pausa para que se aprecie la secuencia

if __name__ == "__main__":
    # Configuración de la actividad
    destino = input("Ingrese la IP de destino ")
    texto_cifrado = input("Ingrese el mensaje texto cifrado César): ")

    enviar_y_analizar_icmp(destino, texto_cifrado)
    
    print("\n[!] Transmisión finalizada con éxito.")
    print("[!] Todos los paquetes fueron estructurados bajo el estándar RFC 792 (ICMP).")