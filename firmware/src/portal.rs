use core::{cell::Cell, fmt::Write as _};

use embassy_net::{Stack, tcp::TcpSocket};
use embassy_time::{Duration, Timer, with_timeout};
use heapless::String;
use tailtec_core::setup_http::{self, Error, MAX_REQUEST_BYTES, Request};

use crate::storage::{Profile, Profiles, Storage};

const READ_TIMEOUT: Duration = Duration::from_secs(8);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

const PAGE_START: &str = r#"<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Настройка Tailtec</title>
<style>
body{font:1rem system-ui,sans-serif;color:#e9f0f6;background:#13212e;margin:0}
main{max-width:30rem;margin:auto;padding:2rem 1rem}
h1{font-size:1.65rem;margin:0 0 1.4rem}
p{line-height:1.5}
label{display:block;margin:.85rem 0 .35rem}
input,button{font:inherit;box-sizing:border-box;width:100%;border-radius:.4rem;padding:.7rem}
input{color:inherit;background:#1c2f40;border:1px solid #9ab1c3}
button{margin-top:1.25rem;border:0;background:#a6dbff;color:#172a32;font-weight:bold}
h2{font-size:1.2rem}
ul{padding:0;list-style:none}
li{display:flex;align-items:center;gap:1rem;justify-content:space-between;border-bottom:1px solid #4a6073;padding:.55rem 0}
li span{white-space:pre-wrap;overflow-wrap:anywhere}
li button{width:auto;margin:0;background:#f5d8c8}
</style>
<main><h1>Настройка Tailtec</h1>
"#;

const FORM: &str = r#"<h2>Добавить или обновить профиль</h2>
<form action="/configure" method="post" accept-charset="UTF-8" autocomplete="off">
<label for="ssid">Имя принимающей Wi-Fi-сети</label>
<input id="ssid" name="ssid" type="text" maxlength="32" required autocapitalize="none" spellcheck="false">
<label for="password">Пароль Wi-Fi</label>
<input id="password" name="password" type="password" minlength="8" maxlength="64" required>
<button type="submit">Проверить и сохранить</button>
</form>
"#;

const PAGE_END: &str = "</main></html>";
const RETRY: &str = "<p>Предыдущий профиль применить не удалось. Проверьте имя сети и пароль и отправьте их снова.</p>";
const ACCEPTED: &str = "<p>Профиль получен. Tailtec проверит подключение к Wi-Fi и покажет результат на дисплее. Если подключение не удастся, снова подключитесь к этой точке настройки и откройте эту страницу.</p>";
const UNAVAILABLE: &str = "<p>Хранилище Wi-Fi-профилей недоступно.</p>";

enum Input {
    ShowForm,
    Submit(Profile),
    Delete(String<32>),
    InvalidProfile,
    Reject(Error),
}

pub async fn serve(
    stack: Stack<'_>,
    previous_failed: bool,
    mut storage: Option<&mut Storage<'_>>,
    profiles: &mut Option<Profiles>,
    has_profiles: &Cell<bool>,
) -> Profile {
    let mut rx = [0; 1024];
    let mut tx = [0; 1024];
    let mut request = [0; MAX_REQUEST_BYTES];
    loop {
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        if socket.accept(80).await.is_err() {
            Timer::after_millis(100).await;
            continue;
        }
        let input = with_timeout(READ_TIMEOUT, read(&mut socket, &mut request)).await;
        request.fill(0);
        let profile = match input {
            Ok(Some(input)) => {
                respond(
                    &mut socket,
                    input,
                    previous_failed,
                    storage.as_deref_mut(),
                    profiles,
                    has_profiles,
                )
                .await
            }
            Ok(None) => None,
            Err(_) => {
                send(
                    &mut socket,
                    "408 Request Timeout",
                    &["<p>Время ожидания запроса истекло. Откройте страницу снова.</p>"],
                )
                .await;
                None
            }
        };
        socket.close();
        let drained = with_timeout(DRAIN_TIMEOUT, socket.flush()).await;
        if let (Some(profile), Ok(Ok(()))) = (profile, drained) {
            return profile;
        }
    }
}

async fn read(socket: &mut TcpSocket<'_>, bytes: &mut [u8]) -> Option<Input> {
    let mut filled = 0_usize;
    loop {
        match setup_http::request(bytes.get(..filled)?) {
            Ok(Some(Request::ShowForm)) => return Some(Input::ShowForm),
            Ok(Some(Request::Submit(body))) => {
                let mut ssid = [0; 32];
                let mut password = [0; 64];
                let profile = setup_http::form(body, &mut ssid, &mut password)
                    .ok()
                    .and_then(|(s, p)| Profile::new(s, p));
                return Some(profile.map_or(Input::InvalidProfile, Input::Submit));
            }
            Ok(Some(Request::Delete(body))) => {
                let mut ssid = [0; 32];
                let target = setup_http::deletion(body, &mut ssid)
                    .ok()
                    .and_then(|ssid| String::try_from(ssid).ok());
                return Some(target.map_or(Input::Reject(Error::BadRequest), Input::Delete));
            }
            Err(error) => return Some(Input::Reject(error)),
            Ok(None) => (),
        }

        let remaining = bytes.get_mut(filled..)?;
        if remaining.is_empty() {
            return Some(Input::Reject(Error::TooLarge));
        }
        let size = socket.read(remaining).await.ok()?;
        if size == 0 {
            return None;
        }
        filled = filled.checked_add(size)?;
    }
}

async fn respond(
    socket: &mut TcpSocket<'_>,
    input: Input,
    previous_failed: bool,
    storage: Option<&mut Storage<'_>>,
    profiles: &mut Option<Profiles>,
    has_profiles: &Cell<bool>,
) -> Option<Profile> {
    match input {
        Input::ShowForm => {
            let notice = if previous_failed { RETRY } else { "" };
            send_profiles(socket, "200 OK", notice, profiles.as_ref()).await;
        }
        Input::Submit(profile) => {
            let Some(profiles) = profiles.as_ref() else {
                send(socket, "503 Service Unavailable", &[UNAVAILABLE]).await;
                return None;
            };
            if !profiles.has_room_for(profile.ssid()) {
                send_profiles(
                    socket,
                    "409 Conflict",
                    "<p>Список заполнен. Чтобы добавить сеть, удалите один из профилей.</p>",
                    Some(profiles),
                )
                .await;
                return None;
            }
            return send(socket, "202 Accepted", &[ACCEPTED])
                .await
                .then_some(profile);
        }
        Input::Delete(ssid) => {
            let (status, notice) = delete(storage, profiles, ssid.as_str());
            has_profiles.set(profiles.as_ref().is_some_and(|saved| !saved.is_empty()));
            send_profiles(socket, status, notice, profiles.as_ref()).await;
        }
        Input::InvalidProfile => {
            send_profiles(
                socket,
                "400 Bad Request",
                "<p>Проверьте имя сети (до 32 байт) и пароль (от 8 до 63 байт или 64 шестнадцатеричных символа).</p>",
                profiles.as_ref(),
            )
            .await;
        }
        Input::Reject(error) => {
            let (status, message) = match error {
                Error::BadRequest => ("400 Bad Request", "<p>Запрос повреждён.</p>"),
                Error::TooLarge => ("413 Content Too Large", "<p>Запрос слишком велик.</p>"),
                Error::NotFound => ("404 Not Found", "<p>Страница не найдена.</p>"),
                Error::MediaType => (
                    "415 Unsupported Media Type",
                    "<p>Формат запроса не поддерживается.</p>",
                ),
                Error::Forbidden => (
                    "403 Forbidden",
                    "<p>Откройте страницу настройки напрямую.</p>",
                ),
            };
            send(
                socket,
                status,
                &[message, r#"<p><a href="/">К настройке</a></p>"#],
            )
            .await;
        }
    }
    None
}

fn delete(
    storage: Option<&mut Storage<'_>>,
    profiles: &mut Option<Profiles>,
    ssid: &str,
) -> (&'static str, &'static str) {
    let Some(storage) = storage else {
        return ("503 Service Unavailable", "");
    };
    match storage.delete(ssid) {
        Ok(saved) => {
            *profiles = Some(saved);
            ("200 OK", "<p>Профиль удалён.</p>")
        }
        Err(error) => {
            esp_println::println!("TAILTEC WIFI storage {:?}", error);
            *profiles = storage.load().ok();
            (
                "500 Internal Server Error",
                "<p>Не удалось удалить профиль.</p>",
            )
        }
    }
}

async fn send_profiles(
    socket: &mut TcpSocket<'_>,
    status: &str,
    notice: &str,
    profiles: Option<&Profiles>,
) {
    let Some(profiles) = profiles else {
        send(socket, "503 Service Unavailable", &[notice, UNAVAILABLE]).await;
        return;
    };
    let _ = with_timeout(
        RESPONSE_TIMEOUT,
        write_profiles(socket, status, notice, profiles),
    )
    .await;
}

async fn write_profiles(
    socket: &mut TcpSocket<'_>,
    status: &str,
    notice: &str,
    profiles: &Profiles,
) -> Option<()> {
    write_head(socket, status).await?;
    write_all(socket, notice.as_bytes()).await?;
    write_all(socket, "<h2>Сохранённые Wi-Fi-профили</h2>".as_bytes()).await?;
    if profiles.is_empty() {
        write_all(socket, "<p>Список пуст.</p>".as_bytes()).await?;
    } else {
        write_all(socket, b"<ul>").await?;
        let mut row = String::<448>::new();
        for profile in profiles.iter() {
            row.clear();
            profile_row(&mut row, profile.ssid()).ok()?;
            write_all(socket, row.as_bytes()).await?;
        }
        write_all(socket, b"</ul>").await?;
    }
    write_all(socket, FORM.as_bytes()).await?;
    write_all(socket, PAGE_END.as_bytes()).await
}

fn profile_row(row: &mut impl core::fmt::Write, ssid: &str) -> core::fmt::Result {
    row.write_str("<li><span><bdi>")?;
    for ch in ssid.chars() {
        match ch {
            '&' => row.write_str("&amp;")?,
            '<' => row.write_str("&lt;")?,
            '>' => row.write_str("&gt;")?,
            _ => row.write_char(ch)?,
        }
    }
    row.write_str(
        r#"</bdi></span><form method="post" action="/delete">
<input type="hidden" name="ssid" value=""#,
    )?;
    for byte in ssid.bytes() {
        write!(row, "{byte:02x}")?;
    }
    row.write_str(r#""><button type="submit">Удалить</button></form></li>"#)
}

async fn send(socket: &mut TcpSocket<'_>, status: &str, content: &[&str]) -> bool {
    matches!(
        with_timeout(RESPONSE_TIMEOUT, write_response(socket, status, content)).await,
        Ok(Some(()))
    )
}

async fn write_response(socket: &mut TcpSocket<'_>, status: &str, content: &[&str]) -> Option<()> {
    write_head(socket, status).await?;
    for part in content {
        write_all(socket, part.as_bytes()).await?;
    }
    write_all(socket, PAGE_END.as_bytes()).await
}

async fn write_head(socket: &mut TcpSocket<'_>, status: &str) -> Option<()> {
    let mut headers = String::<320>::new();
    write!(
        headers,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: same-origin\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n"
    )
    .ok()?;
    write_all(socket, headers.as_bytes()).await?;
    write_all(socket, PAGE_START.as_bytes()).await
}

async fn write_all(socket: &mut TcpSocket<'_>, mut bytes: &[u8]) -> Option<()> {
    while !bytes.is_empty() {
        let written = socket.write(bytes).await.ok()?;
        if written == 0 {
            return None;
        }
        bytes = bytes.get(written..)?;
    }
    Some(())
}
