/// Indicates, that the chip has the WIFI_PWR interrupt.
const PWR_INTERRUPT_PRESENT: &str = "pwr_interrupt_present";
/// The OS adapter and any callbacks used by `hal_init` must be available.
const OSI_FUNCS_REQUIRED: &str = "osi_funcs_required";
const NOMAC_CHANNEL_SET: &str = "nomac_channel_set";

const ESP32_META: &[&str] = &["esp32", NOMAC_CHANNEL_SET];
const ESP32S2_META: &[&str] = &["esp32s2", PWR_INTERRUPT_PRESENT, OSI_FUNCS_REQUIRED];
const ESP32S3_META: &[&str] = &["esp32s3", PWR_INTERRUPT_PRESENT, OSI_FUNCS_REQUIRED];

fn main() {
    let chips = [
        cfg!(feature = "esp32"),
        cfg!(feature = "esp32s2"),
        cfg!(feature = "esp32s3"),
    ]
    .into_iter()
    .filter(|selected| *selected)
    .count();
    assert!(chips == 1, "You must select exactly one chip.");
    let meta = if cfg!(feature = "esp32") {
        ESP32_META
    } else if cfg!(feature = "esp32s2") {
        ESP32S2_META
    } else {
        ESP32S3_META
    };
    for item in meta {
        println!("cargo:rustc-cfg={item}");
    }
}
