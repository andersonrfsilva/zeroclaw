use std::{env, fs, path::PathBuf};
use zeroclaw_config::schema::Config;

#[test]
fn platform_generated_config() {
    let dir = PathBuf::from(env::var_os("OMP_PLATFORM_TOML_DIR").expect("OMP_PLATFORM_TOML_DIR obrigatório"));
    for name in ["daemon.toml", "frontend.toml"] {
        let text = fs::read_to_string(dir.join(name)).expect("fixture TOML do CLI");
        let config: Config = toml::from_str(&text).expect("TOML do CLI");
        config.validate().expect("configuração válida do CLI");
    }
    assert!(toml::from_str::<Config>("[inválido").is_err());
    let invalid: Config = toml::from_str("[runtime_profiles.invalido]\nmax_execution_tree_iterations = 0\n")
        .expect("TOML sintaticamente válido");
    assert!(invalid.validate().is_err());
}
