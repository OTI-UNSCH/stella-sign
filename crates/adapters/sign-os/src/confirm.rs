//! Native "sign this?" dialog for the agent (osascript, PowerShell WinForms, zenity/kdialog); texts go by env var, no shell.

use std::time::Duration;

use sign_domain::model::SignApproval;
use sign_domain::ports::{BoxFuture, SignConfirmer};
use sign_domain::{DomainError, Result};
use tokio::process::Command;

const TITLE: &str = "Firma digital — confirmar";
/// Unanswered dialogs count as "no".
const ANSWER_SECS: u64 = 60;

pub struct OsConfirmer;

pub fn message(a: &SignApproval) -> String {
    let question = if a.documents > 1 {
        format!("¿Firmar estos {} documentos?", a.documents)
    } else {
        "¿Firmar este documento?".to_string()
    };
    format!(
        "La página {}\nquiere firmar «{}»\ncon el certificado {}.\n\n{question}",
        a.origin, a.filename, a.certificate
    )
}

fn command(text: &str) -> Option<Command> {
    if cfg!(target_os = "macos") {
        // Texts as argv, not `system attribute`: osascript reads env vars as Mac Roman (á → √°), argv as UTF-8.
        let mut c = Command::new("osascript");
        c.args(["-e", "on run argv"]).arg("-e").arg(format!(
            "display dialog (item 1 of argv) with title (item 2 of argv) \
             buttons {{\"Cancelar\", \"Firmar\"}} default button \"Firmar\" cancel button \"Cancelar\" \
             with icon caution giving up after {ANSWER_SECS}"
        ));
        c.args(["-e", "end run"]).arg(text).arg(TITLE);
        Some(c)
    } else if cfg!(windows) {
        // The agent runs in the background, so Windows' foreground lock left the dialog behind the
        // browser (the never-shown TopMost owner had no effect): the request timed out unanswered.
        // Now the owner is shown (invisible, topmost) and takes focus with the same ALT trick as
        // the PIN dialog, so the message box opens on top and focused.
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command"]).arg(
            "Add-Type -AssemblyName System.Windows.Forms; \
             Add-Type -Namespace Stella -Name Focus -MemberDefinition '\
               [DllImport(\"user32.dll\")] public static extern void keybd_event(byte k, byte s, uint f, UIntPtr e); \
               [DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr h);'; \
             $f = New-Object System.Windows.Forms.Form -Property @{TopMost = $true; Text = $env:STELLA_TITLE; \
               Opacity = 0; StartPosition = 'CenterScreen'; Size = New-Object System.Drawing.Size(1, 1); \
               FormBorderStyle = 'None'}; \
             $f.Add_Shown({ \
               [Stella.Focus]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero); \
               [Stella.Focus]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero); \
               [void][Stella.Focus]::SetForegroundWindow($f.Handle); \
               $f.Tag = [System.Windows.Forms.MessageBox]::Show($f, $env:STELLA_MSG, $env:STELLA_TITLE, 'OKCancel', 'Warning'); \
               $f.Close() }); \
             [void]$f.ShowDialog(); \
             if ($f.Tag -eq 'OK') { 'Firmar' } else { exit 1 }",
        );
        #[cfg(windows)]
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        Some(c)
    } else {
        None
    }
}

fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

impl SignConfirmer for OsConfirmer {
    fn confirm<'a>(&'a self, approval: &'a SignApproval) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let text = message(approval);
            // zenity and kdialog take the text as an argument (no shell involved).
            let mut cmd = match command(&text) {
                Some(c) => c,
                None => linux_command(&text)?,
            };
            cmd.env("STELLA_MSG", &text)
                .env("STELLA_TITLE", TITLE)
                .kill_on_drop(true);
            let out = tokio::time::timeout(Duration::from_secs(ANSWER_SECS + 15), cmd.output())
                .await
                .map_err(|_| DomainError::unavailable("La confirmación no respondió"))?
                .map_err(|e| {
                    DomainError::unavailable(format!("No se pudo mostrar la confirmación: {e}"))
                })?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            Ok(out.status.success() && !stdout.contains("gave up:true"))
        })
    }
}

fn linux_command(text: &str) -> Result<Command> {
    if which("zenity") {
        let mut c = Command::new("zenity");
        c.args(["--question", "--ok-label=Firmar", "--cancel-label=Cancelar"])
            .arg(format!("--timeout={ANSWER_SECS}"))
            .arg(format!("--title={TITLE}"))
            .arg(format!("--text={text}"));
        Ok(c)
    } else if which("kdialog") {
        let mut c = Command::new("kdialog");
        c.arg("--title").arg(TITLE).arg("--yesno").arg(text);
        Ok(c)
    } else {
        Err(DomainError::unavailable(
            "No hay cómo pedir confirmación (instalar zenity) o desactivar agent.confirm_signing",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_names_page_document_and_certificate() {
        let m = message(&SignApproval {
            origin: "https://intranet.unsch.edu.pe".into(),
            filename: "oficio.pdf".into(),
            certificate: "PEREZ JUAN".into(),
            documents: 1,
        });
        assert!(
            m.contains("https://intranet.unsch.edu.pe")
                && m.contains("«oficio.pdf»")
                && m.contains("PEREZ JUAN")
        );
    }
}
