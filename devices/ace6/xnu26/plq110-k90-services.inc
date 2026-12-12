/* PLQ110 board devices started after the K90 UFS service is initialized. */
void plq110_k90_services_init(void);
extern void annibale_reboot_probe(void);
extern void annibale_pon_log(void);
extern void annibale_audio_cdev_init(void);
extern void annibale_haptic_init(void);
extern void annibale_torch_init(void);
extern void annibale_adsp_init(void);
extern void annibale_audio_reach_init(void);
extern void annibale_mic_init(void);
extern void annibale_camera_init(void);
extern void annibale_iris_init(void);
extern void annibale_outbox_init(void);

void
plq110_k90_services_init(void)
{
	plq110_ramoops_mark(41u);
	annibale_input_init();
	plq110_ramoops_mark(42u);
	annibale_reboot_probe();
	annibale_pon_log();
	annibale_audio_cdev_init();
	annibale_haptic_init();
	annibale_battery_init();
	annibale_torch_init();
	annibale_adsp_init();
	annibale_audio_reach_init();
	annibale_mic_init();
	annibale_camera_init();
	annibale_iris_init();
	annibale_lx_net_early();
	mhi_pcie_init();
	plq110_ramoops_mark(43u);
	adreno8_init();
	annibale_outbox_init();
	plq110_ramoops_mark(44u);
}
