from scapy.all import rdpcap, ICMP
import sys

def cesar_decrypt(text, shift):
    """Descifra el texto aplicando el desplazamiento inverso."""
    result = ""
    for char in text:
        if char.isalpha():
            # Determinamos si es mayúscula o minúscula para mantener el formato
            start = ord('a') if char.islower() else ord('A')
            # Aplicamos la fórmula: (posición - desplazamiento) mod 26
            result += chr((ord(char) - start - shift) % 26 + start)
        else:
            result += char
    return result

def extraer_datos_pcap(nombre_archivo):
    """Extrae los caracteres ocultos en los paquetes ICMP Echo Request."""
    try:
        paquetes = rdpcap(nombre_archivo)
    except Exception as e:
        print(f"Error al abrir el archivo: {e}")
        sys.exit(1)

    mensaje_extraido = ""
    for pkt in paquetes:
        # Filtramos: Solo ICMP tipo 8 (Request) que tengan carga útil (Raw)
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8:
            if pkt.haslayer('Raw'):
                try:
                    # Leemos el byte y lo convertimos a caracter
                    caracter = pkt['Raw'].load.decode('utf-8')
                    mensaje_extraido += caracter
                except:
                    continue
    return mensaje_extraido

def realizar_ataque_mitm(texto_cifrado):
    """Prueba las 26 combinaciones e identifica la más coherente."""
    # Agregamos 'lau' y 'shb' a las palabras clave para que el script las reconozca
    keywords = ["lau", "shb", "hola", "mensaje", "cripto", "seguridad"]
    
    print("\n" + "="*60)
    print(f" INTERCEPCIÓN MITM - ANÁLISIS DE FUERZA BRUTA ")
    print(f" Texto Cifrado Detectado: {texto_cifrado}")
    print("="*60 + "\n")

    for i in range(26):
        descifrado = cesar_decrypt(texto_cifrado, i)
        
        # Si el texto descifrado contiene alguna de nuestras palabras clave...
        es_probable = any(word in descifrado.lower() for word in keywords)
        
        # Marcamos la línea para que tú la pintes de verde en tu informe
        if es_probable:
            print(f"Clave {i:2}: {descifrado:<40} <--- [!] ESTE ES EL MENSAJE EN CLARO")
        else:
            print(f"Clave {i:2}: {descifrado}")

if __name__ == "__main__":
    # Verificamos si pasaste el archivo por terminal, si no, usamos el tuyo por defecto
    archivo = sys.argv[1] if len(sys.argv) > 1 else "pingGoogle.pcapng"
    
    print(f"[*] Analizando captura: {archivo}...")
    texto = extraer_datos_pcap(archivo)
    
    if texto:
        realizar_ataque_mitm(texto)
    else:
        print("No se encontraron caracteres ocultos en los paquetes ICMP.")