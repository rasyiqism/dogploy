//! Authorized WebSocket endpoints for live logs and interactive terminals.

pub mod authorize;
pub mod logs;
pub mod terminal;

pub use logs::{docker_container_logs_ws, drawer_logs_ws, listen_deployment_ws};
pub use terminal::{docker_container_terminal_ws, terminal_ws};
