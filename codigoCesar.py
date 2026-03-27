def cifrado_cesar(texto, desplazamiento):
    resultado = ""

    for caracter in texto:
        if caracter.isalpha():
            # Determina si es mayúscula o minúscula
            if caracter.isupper():
                base = ord('A')
            else:
                base = ord('a')

            # Aplica el desplazamiento dentro del alfabeto
            nuevo_caracter = chr((ord(caracter) - base + desplazamiento) % 26 + base)
            resultado += nuevo_caracter
        else:
            # Mantiene espacios, números y símbolos sin cambios
            resultado += caracter

    return resultado


# Entrada de datos
texto = input("Ingrese el texto a cifrar: ")
desplazamiento = int(input("Ingrese el desplazamiento: "))

# Cifrado
texto_cifrado = cifrado_cesar(texto, desplazamiento)

# Salida
print("Texto cifrado:", texto_cifrado)