import tkinter as tk
from tkinter import ttk, messagebox
import smtplib
from email.message import EmailMessage
from datetime import datetime


class MailtrapSMTPApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Envío SMTP (Mailtrap) - Tkinter (sin STARTTLS)")
        self.geometry("1100x650")
        self.minsize(900, 550)

        self._build_ui()

    def _build_ui(self):
        # ====== Frame superior: conexión + datos del correo ======
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")

        # Conexión
        conn = ttk.LabelFrame(top, text="Conexión SMTP", padding=10)
        conn.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.host_var = tk.StringVar(value="smtp.mailtrap.io")
        self.port_var = tk.StringVar(value="25")
        self.user_var = tk.StringVar(value="")
        self.pass_var = tk.StringVar(value="")

        self._add_labeled_entry(conn, "Host:", self.host_var, 0, 0, width=28)
        self._add_labeled_entry(conn, "Puerto:", self.port_var, 0, 2, width=8)
        self._add_labeled_entry(conn, "Username:", self.user_var, 1, 0, width=28)
        self._add_labeled_entry(conn, "Password:", self.pass_var, 1, 2, width=20, show="*")

        # Mensaje
        msg = ttk.LabelFrame(top, text="Mensaje", padding=10)
        msg.pack(side="left", fill="x", expand=True, padx=(8, 0))

        self.from_var = tk.StringVar(value="alumno@ejemplo.com")
        self.to_var = tk.StringVar(value="destino@ejemplo.com")
        self.subj_var = tk.StringVar(value="Prueba SMTP con HTML (Tkinter)")

        self._add_labeled_entry(msg, "From:", self.from_var, 0, 0, width=35)
        self._add_labeled_entry(msg, "To:", self.to_var, 0, 2, width=35)
        self._add_labeled_entry(msg, "Subject:", self.subj_var, 1, 0, width=75, colspan=3)

        # Botones
        btns = ttk.Frame(self, padding=(10, 0, 10, 10))
        btns.pack(fill="x")

        send_btn = ttk.Button(btns, text="Enviar correo", command=self.send_email)
        send_btn.pack(side="left")

        clear_log_btn = ttk.Button(btns, text="Limpiar log", command=self.clear_log)
        clear_log_btn.pack(side="left", padx=8)

        sample_btn = ttk.Button(btns, text="Insertar HTML de ejemplo", command=self.insert_sample_html)
        sample_btn.pack(side="left", padx=8)

        # ====== Panel central: dos ventanas grandes (HTML y LOG) ======
        center = ttk.PanedWindow(self, orient="horizontal")
        center.pack(fill="both", expand=True, padx=10, pady=10)

        left_frame = ttk.Labelframe(center, text="Cuerpo del correo (HTML)", padding=6)
        right_frame = ttk.Labelframe(center, text="Respuestas del servidor / Log", padding=6)

        center.add(left_frame, weight=3)
        center.add(right_frame, weight=2)

        # Text HTML (izquierda)
        self.html_text = tk.Text(left_frame, wrap="word", undo=True)
        self.html_text.pack(fill="both", expand=True)
        self.insert_sample_html()

        # Text LOG (derecha)
        self.log_text = tk.Text(right_frame, wrap="word", state="disabled")
        self.log_text.pack(fill="both", expand=True)

        self.log("Aplicación iniciada. Rellena los datos SMTP de Mailtrap y envía un correo.")

    def _add_labeled_entry(self, parent, label, var, r, c, width=20, show=None, colspan=1):
        ttk.Label(parent, text=label).grid(row=r, column=c, sticky="w", padx=(0, 6), pady=4)
        entry = ttk.Entry(parent, textvariable=var, width=width, show=show)
        entry.grid(row=r, column=c + 1, columnspan=colspan, sticky="we", pady=4)
        parent.grid_columnconfigure(c + 1, weight=1)

    def log(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{ts}] {text}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def insert_sample_html(self):
        sample = """<html>
  <body style="font-family: Arial, sans-serif;">
    <h2 style="color:#2a7ae2;">Hola desde Tkinter 👋</h2>
    <p>Este es un correo de prueba enviado a <b>Mailtrap</b> usando <code>smtplib</code>.</p>
    <p>Contenido en <i>HTML</i>, sin STARTTLS (según enunciado).</p>
    <hr>
    <ul>
      <li>Alumno: Tu Nombre</li>
      <li>Módulo: Programación / Servicios</li>
      <li>Fecha: (se puede poner dinámica)</li>
    </ul>
  </body>
</html>"""
        self.html_text.delete("1.0", "end")
        self.html_text.insert("1.0", sample)

    def send_email(self):
        host = self.host_var.get().strip()
        port_str = self.port_var.get().strip()
        user = self.user_var.get().strip()
        pwd = self.pass_var.get()

        from_addr = self.from_var.get().strip()
        to_addr = self.to_var.get().strip()
        subject = self.subj_var.get().strip()
        html_body = self.html_text.get("1.0", "end").strip()

        # Validaciones mínimas
        if not host or not port_str or not user or not pwd:
            messagebox.showwarning("Faltan datos", "Rellena host, puerto, username y password.")
            return
        if not from_addr or not to_addr:
            messagebox.showwarning("Faltan datos", "Rellena From y To.")
            return
        try:
            port = int(port_str)
        except ValueError:
            messagebox.showerror("Puerto inválido", "El puerto debe ser un número.")
            return

        # Construir mensaje con HTML
        msg = EmailMessage()
        msg["From"] = from_addr
        msg["To"] = to_addr
        msg["Subject"] = subject
        msg.set_content("Tu cliente de correo no soporta HTML.")
        msg.add_alternative(html_body, subtype="html")

        self.log(f"Conectando a {host}:{port} ... (sin STARTTLS)")
        try:
            # Abrimos SMTP sin starttls()
            with smtplib.SMTP(host, port, timeout=15) as server:
                # Activar debug para capturar diálogo SMTP
                server.set_debuglevel(1)

                # Redirigir la salida del debug al log (hack sencillo)
                # smtplib escribe el debug en stdout; para capturarlo de forma
                # elegante haría falta redirigir stdout. Aquí lo dejamos como
                # log "manual" y mostramos los pasos principales:
                self.log("Conexión establecida. Haciendo login...")
                server.login(user, pwd)
                self.log("Login OK. Enviando mensaje...")
                server.send_message(msg)
                self.log("✅ Correo enviado correctamente a Mailtrap.")

            messagebox.showinfo("Enviado", "Correo enviado correctamente (revisa Mailtrap Inbox).")

        except smtplib.SMTPAuthenticationError as e:
            self.log(f"❌ Error de autenticación: {e}")
            messagebox.showerror("Auth Error", "Usuario/contraseña incorrectos o el servidor requiere TLS.")
        except smtplib.SMTPException as e:
            self.log(f"❌ Error SMTP: {e}")
            messagebox.showerror("SMTP Error", f"Error SMTP: {e}")
        except Exception as e:
            self.log(f"❌ Error general: {e}")
            messagebox.showerror("Error", str(e))


if __name__ == "__main__":
    app = MailtrapSMTPApp()
    app.mainloop()
