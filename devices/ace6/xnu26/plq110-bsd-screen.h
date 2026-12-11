/* Passive, fixed board-kernel diagnostics. No event number can claim EL0. */
#ifndef PLQ110_BSD_SCREEN_H
#define PLQ110_BSD_SCREEN_H
enum plq110_screen_event {
    PLQ_IRQ_IN=1, PLQ_IRQ_RETURN, PLQ_GIC_READY, PLQ_BOOT_THREAD, PLQ_BSD,
    PLQ_FIND, PLQ_FIND_RETURN, PLQ_MD0, PLQ_MOUNT, PLQ_MOUNT_ERR, PLQ_VFS,
    PLQ_ROOT_ERR, PLQ_APFS, PLQ_LAUNCH, PLQ_EXEC_RETURN, PLQ_GIC_STOP
};
void plq110_panel_event(unsigned int event, unsigned int value);
void plq110_panel_pid1(const unsigned char id[8]);
void plq110_panel_repaint(void);
#endif
