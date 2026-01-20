import socket
import struct
import random
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime, timezone


# =========================
# DNS (UDP) - mínimo A/PTR
# =========================

QTYPE_A = 1
QTYPE_PTR = 12
QCLASS_IN = 1


def encode_dns_name(name: str) -> bytes:
    name = name.strip().strip(".")
    if not name:
        return b"\x00"
    parts = name.split(".")
    out = b""
    for p in parts:
        if len(p) > 63:
            raise ValueError("Etiqueta DNS demasiado larga")
        out += bytes([len(p)]) + p.encode("ascii", errors="ignore")
    return out + b"\x00"


def decode_dns_name(data: bytes, offset: int):
    """
    Devuelve (nombre, nuevo_offset). Soporta compresión (punteros 0xC0..).
    """
    labels = []
    jumped = False
    original_offset = offset

    while True:
        if offset >= len(data):
            raise ValueError("Respuesta DNS corrupta (offset fuera de rango)")

        length = data[offset]

        # puntero
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("Respuesta DNS corrupta (puntero incompleto)")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                original_offset = offset + 2
                jumped = True
            offset = pointer
            continue

        # fin de nombre
        if length == 0:
            offset += 1
            break

        offset += 1
        label = data[offset:offset + length]
        labels.append(label.decode("ascii", errors="ignore"))
        offset += length

    name = ".".join(labels)
    return name, (original_offset if jumped else offset)


def build_dns_query(qname: str, qtype: int) -> (int, bytes):
    txid = random.randint(0, 65535)
    flags = 0x0100  # RD=1 (recursion desired)
    qdcount = 1
    ancount = nscount = arcount = 0
    header = struct.pack("!HHHHHH", txid, flags, qdcount, ancount, nscount, arcount)
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, QCLASS_IN)
    return txid, header + question


def parse_dns_response(data: bytes, expected_txid: int):
    if len(data) < 12:
        raise ValueError("Respuesta DNS demasiado corta")

    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    if txid != expected_txid:
        raise ValueError("TXID no coincide (respuesta no esperada)")

    rcode = flags & 0x000F
    if rcode != 0:
        # 3 = NXDOMAIN, etc.
        raise ValueError(f"Error DNS (RCODE={rcode})")

    offset = 12

    # Saltar preguntas
    for _ in range(qdcount):
        _, offset = decode_dns_name(data, offset)
        offset += 4  # QTYPE + QCLASS

    answers = []
    # Parsear answers
    for _ in range(ancount):
        name, offset = decode_dns_name(data, offset)
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength

        answers.append((name, rtype, rclass, ttl, rdata, data))

    return answers


def dns_query(server_ip: str, qname: str, qtype: int, timeout=2.5):
    txid, packet = build_dns_query(qname, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (server_ip, 53))
        resp, _ = s.recvfrom(4096)
    return parse_dns_response(resp, txid)


def ipv4_to_ptr(ip: str) -> str:
    parts = ip.strip().split(".")
    if len(parts) != 4:
        raise ValueError("IP no válida (se espera IPv4)")
    for p in parts:
        n = int(p)
        if n < 0 or n > 255:
            raise ValueError("IP no válida (octeto fuera de rango)")
    return ".".join(reversed(parts)) + ".in-addr.arpa"


def extract_a_records(answers):
    ips = []
    for name, rtype, rclass, ttl, rdata, _full in answers:
        if rtype == QTYPE_A and rclass == QCLASS_IN and len(rdata) == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


def extract_ptr_records(answers):
    names = []
    for name, rtype, rclass, ttl, rdata, full in answers:
        if rtype == QTYPE_PTR and rclass == QCLASS_IN:
            # rdata contiene un nombre DNS (posiblemente comprimido)
            ptr_name, _ = decode_dns_name(full, len(full) - len(rdata))
            # OJO: el offset correcto para decodificar rdata no es trivial si hay compresión.
            # Solución robusta: reconstruir offset al inicio de rdata NO está disponible aquí.
            # Mejor: decodificar rdata como nombre sin punteros:
            try:
                # Intento 1: sin punteros (común en PTR)
                ptr_labels = []
                off = 0
                while off < len(rdata):
                    ln = rdata[off]
                    if ln == 0:
                        break
                    off += 1
                    ptr_labels.append(rdata[off:off + ln].decode("ascii", errors="ignore"))
                    off += ln
                ptr_name = ".".join(ptr_labels)
            except Exception:
                ptr_name = "(PTR no decodificable)"
            if ptr_name:
                names.append(ptr_name)
    return names


# =========================
# NTP (UDP/123)
# =========================

NTP_EPOCH = 2208988800  # segundos entre 1900-01-01 y 1970-01-01


def ntp_query(server: str, timeout=2.5):
    """
    Devuelve datetime UTC y datetime local.
    """
    packet = bytearray(48)
    # LI=0, VN=4, Mode=3 (client) -> 0b00 100 011 = 0x23
    packet[0] = 0x23

    addr = (server, 123)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, addr)
        data, _ = s.recvfrom(1024)

    if len(data) < 48:
        raise ValueError("Respuesta NTP inválida")

    # Transmit Timestamp: bytes 40..47
    secs, frac = struct.unpack("!II", data[40:48])
    unix_time = secs - NTP_EPOCH + (frac / 2**32)

    dt_utc = datetime.fromtimestamp(unix_time, tz=timezone.utc)
    dt_local = dt_utc.astimezone()  # a tu zona local
    return dt_utc, dt_local


# =========================
# Tkinter App
# =========================

class NetworkLab(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("NetworkLab - DNS & NTP (Python + Tkinter)")
        self.geometry("1100x650")
        self.minsize(900, 550)

        self._build_ui()

    def _build_ui(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="both", expand=True)

        # Panel principal con pestañas
        notebook = ttk.Notebook(top)
        notebook.pack(side="left", fill="both", expand=True)

        # Panel log
        log_frame = ttk.Labelframe(top, text="Log / Respuestas", padding=6)
        log_frame.pack(side="right", fill="both", expand=False)

        self.log_text = tk.Text(log_frame, width=45, wrap="word", state="disabled")
        self.log_text.pack(fill="both", expand=True)

        # Tabs
        self._build_dns_tab(notebook)
        self._build_ntp_tab(notebook)

        self.log("NetworkLab iniciado. Usa DNS y NTP desde las pestañas.")

    def log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{ts}] {msg}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    # -------- DNS tab --------
    def _build_dns_tab(self, notebook: ttk.Notebook):
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="DNS")

        # DNS server selection
        server_box = ttk.LabelFrame(tab, text="Servidor DNS público", padding=10)
        server_box.pack(fill="x")

        self.dns_server_var = tk.StringVar(value="8.8.8.8")
        servers = [
            "8.8.8.8 (Google)",
            "1.1.1.1 (Cloudflare)",
            "9.9.9.9 (Quad9)",
            "208.67.222.222 (OpenDNS)"
        ]
        self.dns_server_combo = ttk.Combobox(server_box, values=servers, state="readonly", width=35)
        self.dns_server_combo.current(0)
        self.dns_server_combo.pack(side="left")
        ttk.Button(server_box, text="Usar seleccionado", command=self._apply_dns_server).pack(side="left", padx=8)

        ttk.Label(server_box, text="Servidor actual:").pack(side="left", padx=(20, 6))
        self.dns_server_label = ttk.Label(server_box, textvariable=self.dns_server_var)
        self.dns_server_label.pack(side="left")

        # Forward lookup
        fwd = ttk.LabelFrame(tab, text="Nombre → IP (A)", padding=10)
        fwd.pack(fill="x", pady=(10, 0))

        self.domain_var = tk.StringVar(value="example.com")
        ttk.Label(fwd, text="Nombre:").pack(side="left")
        ttk.Entry(fwd, textvariable=self.domain_var, width=40).pack(side="left", padx=8)
        ttk.Button(fwd, text="Resolver", command=self.resolve_a).pack(side="left", padx=8)

        self.a_result_var = tk.StringVar(value="")
        ttk.Label(fwd, text="IP(s):").pack(side="left", padx=(20, 6))
        ttk.Entry(fwd, textvariable=self.a_result_var, width=45, state="readonly").pack(side="left", padx=8)

        # Reverse lookup
        rev = ttk.LabelFrame(tab, text="IP → Nombre (PTR)", padding=10)
        rev.pack(fill="x", pady=(10, 0))

        self.ip_var = tk.StringVar(value="8.8.8.8")
        ttk.Label(rev, text="IPv4:").pack(side="left")
        ttk.Entry(rev, textvariable=self.ip_var, width=20).pack(side="left", padx=8)
        ttk.Button(rev, text="Reverse", command=self.resolve_ptr).pack(side="left", padx=8)

        self.ptr_result_var = tk.StringVar(value="")
        ttk.Label(rev, text="Nombre:").pack(side="left", padx=(20, 6))
        ttk.Entry(rev, textvariable=self.ptr_result_var, width=55, state="readonly").pack(side="left", padx=8)

        # Nota
        note = ttk.Label(
            tab,
            text="Nota: Las consultas DNS se envían por UDP al DNS público elegido (puerto 53).",
        )
        note.pack(anchor="w", pady=10)

    def _apply_dns_server(self):
        sel = self.dns_server_combo.get()
        ip = sel.split()[0].strip()
        self.dns_server_var.set(ip)
        self.log(f"Servidor DNS seleccionado: {sel}")

    def resolve_a(self):
        server = self.dns_server_var.get().strip()
        domain = self.domain_var.get().strip()
        if not domain:
            messagebox.showwarning("Falta dato", "Introduce un nombre de dominio.")
            return
        try:
            self.log(f"DNS A query → {domain} (server {server})")
            answers = dns_query(server, domain, QTYPE_A)
            ips = extract_a_records(answers)
            if ips:
                self.a_result_var.set(", ".join(ips))
                self.log(f"Respuesta A: {ips}")
            else:
                self.a_result_var.set("")
                self.log("No se han encontrado registros A.")
        except Exception as e:
            self.a_result_var.set("")
            self.log(f"Error DNS A: {e}")
            messagebox.showerror("DNS Error", str(e))

    def resolve_ptr(self):
        server = self.dns_server_var.get().strip()
        ip = self.ip_var.get().strip()
        if not ip:
            messagebox.showwarning("Falta dato", "Introduce una IPv4.")
            return
        try:
            qname = ipv4_to_ptr(ip)
            self.log(f"DNS PTR query → {ip} ({qname}) (server {server})")
            answers = dns_query(server, qname, QTYPE_PTR)
            names = extract_ptr_records(answers)
            if names:
                self.ptr_result_var.set(", ".join(names))
                self.log(f"Respuesta PTR: {names}")
            else:
                self.ptr_result_var.set("")
                self.log("No se han encontrado registros PTR.")
        except Exception as e:
            self.ptr_result_var.set("")
            self.log(f"Error DNS PTR: {e}")
            messagebox.showerror("DNS Error", str(e))

    # -------- NTP tab --------
    def _build_ntp_tab(self, notebook: ttk.Notebook):
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="NTP")

        box = ttk.LabelFrame(tab, text="Consulta hora oficial por NTP (UDP/123)", padding=10)
        box.pack(fill="x")

        self.ntp_server_var = tk.StringVar(value="pool.ntp.org")
        ttk.Label(box, text="Servidor NTP:").pack(side="left")
        ttk.Entry(box, textvariable=self.ntp_server_var, width=35).pack(side="left", padx=8)
        ttk.Button(box, text="Consultar hora", command=self.query_ntp).pack(side="left", padx=8)

        res = ttk.LabelFrame(tab, text="Resultado", padding=10)
        res.pack(fill="x", pady=(10, 0))

        self.ntp_utc_var = tk.StringVar(value="")
        self.ntp_local_var = tk.StringVar(value="")

        ttk.Label(res, text="Hora UTC:").grid(row=0, column=0, sticky="w", padx=4, pady=6)
        ttk.Entry(res, textvariable=self.ntp_utc_var, width=55, state="readonly").grid(row=0, column=1, sticky="w", padx=4, pady=6)

        ttk.Label(res, text="Hora local:").grid(row=1, column=0, sticky="w", padx=4, pady=6)
        ttk.Entry(res, textvariable=self.ntp_local_var, width=55, state="readonly").grid(row=1, column=1, sticky="w", padx=4, pady=6)

        hint = ttk.Label(
            tab,
            text="Ejemplos de servidor: pool.ntp.org, time.google.com, time.cloudflare.com",
        )
        hint.pack(anchor="w", pady=10)

    def query_ntp(self):
        server = self.ntp_server_var.get().strip()
        if not server:
            messagebox.showwarning("Falta dato", "Introduce un servidor NTP.")
            return
        try:
            self.log(f"NTP query → {server}")
            dt_utc, dt_local = ntp_query(server)
            self.ntp_utc_var.set(dt_utc.strftime("%Y-%m-%d %H:%M:%S %Z"))
            self.ntp_local_var.set(dt_local.strftime("%Y-%m-%d %H:%M:%S %Z%z"))
            self.log(f"NTP OK: UTC={self.ntp_utc_var.get()} | Local={self.ntp_local_var.get()}")
        except Exception as e:
            self.ntp_utc_var.set("")
            self.ntp_local_var.set("")
            self.log(f"Error NTP: {e}")
            messagebox.showerror("NTP Error", str(e))


if __name__ == "__main__":
    app = NetworkLab()
    app.mainloop()
