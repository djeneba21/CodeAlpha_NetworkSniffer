# Importation des bibliothèques nécessaires
import argparse  # Pour gérer les arguments de la ligne de commande
from datetime import datetime  # Pour afficher l'heure des paquets
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list  # Scapy pour capturer et analyser les paquets réseau


def format_payload(payload_bytes, max_len=60):
    """Affiche le payload de maniere lisible, en le tronquant si trop long.
    
    Le payload est le contenu (les données) d'un paquet réseau.
    Cette fonction convertit les octets en texte lisible.
    """
    # Essayer de convertir les octets en texte UTF-8
    try:
        text = payload_bytes.decode("utf-8", errors="replace")
    except Exception:
        # Si ça échoue, afficher les octets bruts
        text = str(payload_bytes)
    # Remplacer les sauts de ligne par des espaces pour garder tout sur une ligne
    text = text.replace("\n", " ").replace("\r", " ")
    # Couper le texte si trop long pour ne pas surcharger l'affichage
    if len(text) > max_len:
        text = text[:max_len] + "..."
    return text


def get_protocol_name(packet):
    """Determine le protocole de transport du paquet.
    
    Les protocoles principaux sont :
    - TCP : pour les connexions fiables (web, email)
    - UDP : pour les connexions rapides (streaming, jeux)
    - ICMP : pour les diagnostics (ping)
    """
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "AUTRE"


def packet_callback(packet):
    """Fonction appelee pour chaque paquet capture.
    
    Cette fonction est exécutée automatiquement par Scapy
    chaque fois qu'un nouveau paquet est capturé sur le réseau.
    Elle extrait et affiche les informations importantes du paquet.
    """
    # Ignorer les paquets qui ne sont pas de type IP (comme ARP)
    if not packet.haslayer(IP):
        return

    # Récupérer la couche IP du paquet
    ip_layer = packet[IP]
    # Déterminer le protocole (TCP, UDP, ICMP...)
    proto = get_protocol_name(packet)
    # Obtenir l'heure actuelle
    timestamp = datetime.now().strftime("%H:%M:%S")

    # Adresses IP source et destination
    src = ip_layer.src  # IP de l'expéditeur
    dst = ip_layer.dst  # IP du destinataire

    # Ports source et destination (pour TCP et UDP)
    sport = dport = None
    if packet.haslayer(TCP):
        sport = packet[TCP].sport  # Port source TCP
        dport = packet[TCP].dport  # Port destination TCP
    elif packet.haslayer(UDP):
        sport = packet[UDP].sport  # Port source UDP
        dport = packet[UDP].dport  # Port destination UDP

    # Afficher les informations du paquet
    print(f"[{timestamp}] {proto:5} | {src}:{sport if sport else '-'} -> {dst}:{dport if dport else '-'}  (taille: {len(packet)} octets)")

    # Si le paquet contient des données brutes (payload), les afficher
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        print(f"          payload: {format_payload(payload)}")


def list_interfaces():
    """Affiche les interfaces reseau disponibles.
    
    Une interface réseau est la carte réseau de l'ordinateur
    (Wi-Fi, Ethernet, etc.). Cette fonction liste toutes les interfaces
    disponibles pour que l'utilisateur puisse choisir laquelle écouter.
    """
    print("Interfaces reseau disponibles :")
    for iface in get_if_list():
        print(f"  - {iface}")


def main():
    """Fonction principale du programme.
    
    Elle configure les options de ligne de commande et lance
    la capture des paquets réseau.
    """
    # Créer un analyseur d'arguments pour la ligne de commande
    parser = argparse.ArgumentParser(description="Sniffer reseau simple (CodeAlpha Task 1)")
    # Option pour choisir l'interface réseau
    parser.add_argument("-i", "--interface", default=None, help="Interface reseau a utiliser (ex: 'Wi-Fi')")
    # Option pour filtrer les paquets (ex: seulement le trafic web)
    parser.add_argument("-f", "--filter", default=None, help="Filtre BPF (ex: 'tcp port 80', 'udp', 'icmp')")
    # Option pour limiter le nombre de paquets à capturer
    parser.add_argument("-c", "--count", type=int, default=0, help="Nombre de paquets a capturer (0 = infini, Ctrl+C pour arreter)")
    # Option pour lister les interfaces disponibles
    parser.add_argument("--list-interfaces", action="store_true", help="Lister les interfaces disponibles et quitter")
    args = parser.parse_args()

    # Si l'utilisateur demande de lister les interfaces, les afficher et quitter
    if args.list_interfaces:
        list_interfaces()
        return

    # Afficher un résumé de la configuration
    print("=== CodeAlpha - Network Sniffer ===")
    print(f"Interface : {args.interface if args.interface else 'par defaut'}")
    print(f"Filtre    : {args.filter if args.filter else 'aucun (tout le trafic)'}")
    print(f"Nombre    : {'illimite (Ctrl+C pour arreter)' if args.count == 0 else args.count}")
    print("Capture en cours... (necessite les droits Administrateur)\n")

    # Lancer la capture des paquets
    try:
        sniff(
            iface=args.interface,  # Interface réseau à écouter
            filter=args.filter,  # Filtre BPF pour ne capturer que certains paquets
            prn=packet_callback,  # Fonction à appeler pour chaque paquet
            count=args.count if args.count > 0 else 0,  # Nombre de paquets (0 = illimité)
            store=False,  # Ne pas stocker les paquets en mémoire
        )
    except PermissionError:
        # Erreur si l'utilisateur n'a pas les droits administrateur
        print("ERREUR: Permissions insuffisantes. Lance PowerShell en tant qu'Administrateur.")
    except KeyboardInterrupt:
        # L'utilisateur a appuyé sur Ctrl+C pour arrêter
        print("\nCapture arretee par l'utilisateur.")


# Ce bloc permet d'exécuter le programme directement
# depuis la ligne de commande : python network_sniffer.py
if __name__ == "__main__":
    main()