from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
import smtplib
import os
import ssl

class EmailService:

    SMTP_SERVER = ""
    SMTP_PORT = 587
    
    SMTP_USERNAME = ""
    
    SMTP_PASSWORD = ""
    
    FROM_EMAIL = "security-team@example.com"
     

    def send_email(
        self,
        to_list,
        cc_list,
        subject,
        html_body,
        attachment_path=None
    ):

        if not to_list:
            raise ValueError(
                "Recipient list cannot be empty"
            )

        msg = MIMEMultipart()

        msg["From"] = self.FROM_EMAIL
        msg["To"] = ",".join(to_list)
        msg["Cc"] = ",".join(cc_list)
        msg["Subject"] = subject

        msg.attach(
            MIMEText(
                html_body,
                "html"
            )
        )

        if attachment_path:

            with open(
                attachment_path,
                "rb"
            ) as attachment:

                part = MIMEBase(
                    "application",
                    "octet-stream"
                )

                part.set_payload(
                    attachment.read()
                )

            encoders.encode_base64(part)

            filename = os.path.basename(
                attachment_path
            )

            part.add_header(
                "Content-Disposition",
                f'attachment; filename="{filename}"'
            )

            msg.attach(part)

        recipients = to_list + cc_list

        try:

            print(
                f"Connecting to "
                f"{self.SMTP_SERVER}:{self.SMTP_PORT}"
            )

            with smtplib.SMTP(
                self.SMTP_SERVER,
                self.SMTP_PORT,
                timeout=60
            ) as server:

                # Enable SMTP debugging
                server.set_debuglevel(1)

                print("EHLO...")
                server.ehlo()

                print("STARTTLS...")

                context = ssl.create_default_context()
                
                # Troubleshooting only
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                server.starttls(context=context)
                
                print("TLS Established")

                server.ehlo()

                print(
                    f"Authenticating as "
                    f"{self.SMTP_USERNAME}"
                )

                server.login(
                    self.SMTP_USERNAME,
                    self.SMTP_PASSWORD
                )

                print("Sending email...")

                server.sendmail(
                    self.FROM_EMAIL,
                    recipients,
                    msg.as_string()
                )

            print(
                f"Email sent successfully "
                f"to {recipients}"
            )

        except Exception as ex:

            print(
                f"Failed to send email: "
                f"{str(ex)}"
            )

            raise