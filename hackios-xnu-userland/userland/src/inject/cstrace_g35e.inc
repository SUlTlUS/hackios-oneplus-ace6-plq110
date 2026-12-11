/* g35e activation-chain hooks and the complete cstrace target table.
 * Included by cstrace.c after the shared helpers and the high-frequency touch hooks.
 * Positional target initializers use struct hook_target's declaration order. */

/* ---- Preferences: _UIRemoteKeyboards and arbiter-client connection chain ------------------------ */

static BOOL (*remote_enabled_original)(id, SEL);

static BOOL
cs_remote_enabled(id self, SEL selector)
{
	BOOL result = remote_enabled_original(self, selector);

	csay("arbena us=%llu self=%p ret=%d", cs_now(), (void *)self, (int)result);
	return result;
}

static id (*create_arbiter_original)(id, SEL);

static id
cs_create_arbiter(id self, SEL selector)
{
	id result = create_arbiter_original(self, selector);
	char brief[64];

	object_brief(result, brief, sizeof(brief));
	csay("arbcreate us=%llu self=%p conn=%s", cs_now(), (void *)self, brief);
	return result;
}

static void (*start_connection_original)(id, SEL);

static void
cs_start_connection(id self, SEL selector)
{
	csay("arbstart us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	start_connection_original(self, selector);
}

static void (*check_connection_original)(id, SEL);

static void
cs_check_connection(id self, SEL selector)
{
	csay("arbcheck us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	check_connection_original(self, selector);
}

static void
log_failed_connection(const char *tag, id self, id error)
{
	char error_text[128];

	error_summary(error, error_text, sizeof(error_text));
	csay("%s us=%llu self=%p/%s err=%s", tag, cs_now(), (void *)self,
	    object_class(self), error_text);
}

static void (*rkb_queue_failed_original)(id, SEL, id);

static void
cs_rkb_queue_failed(id self, SEL selector, id error)
{
	log_failed_connection("rkbqfail", self, error);
	rkb_queue_failed_original(self, selector, error);
}

static void (*client_queue_failed_original)(id, SEL, id);

static void
cs_client_queue_failed(id self, SEL selector, id error)
{
	log_failed_connection("cliqfail", self, error);
	client_queue_failed_original(self, selector, error);
}

static void (*client_did_fail_original)(id, SEL);

static void
cs_client_did_fail(id self, SEL selector)
{
	csay("clifail us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	client_did_fail_original(self, selector);
}

static void (*destination_did_fail_original)(id, SEL);

static void
cs_destination_did_fail(id self, SEL selector)
{
	csay("dstfail us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	destination_did_fail_original(self, selector);
}

static void
log_configure_arbiter(const char *tag, id self, id communication)
{
	char brief[72];

	object_brief(communication, brief, sizeof(brief));
	csay("%s us=%llu self=%p/%s comm=%s", tag, cs_now(), (void *)self,
	    object_class(self), brief);
}

static void (*client_configure_original)(id, SEL, id);

static void
cs_client_configure(id self, SEL selector, id communication)
{
	log_configure_arbiter("cliconf", self, communication);
	client_configure_original(self, selector, communication);
}

static void (*destination_configure_original)(id, SEL, id);

static void
cs_destination_configure(id self, SEL selector, id communication)
{
	log_configure_arbiter("dstconf", self, communication);
	destination_configure_original(self, selector, communication);
}

static BOOL (*input_destination_changed_original)(id, SEL, BOOL, double, BOOL, BOOL, id);

static BOOL
cs_input_destination_changed(id self, SEL selector, BOOL changed, double iav_height,
    BOOL iav_relevant, BOOL notify_remote, id scene)
{
	char scene_text[88];
	BOOL result;

	scene_summary(scene, scene_text, sizeof(scene_text));
	csay("dstchg us=%llu self=%p chg=%d iav=%.2f rel=%d notify=%d scene=%s",
	    cs_now(), (void *)self, (int)changed, iav_height, (int)iav_relevant,
	    (int)notify_remote, scene_text);
	result = input_destination_changed_original(self, selector, changed, iav_height,
	    iav_relevant, notify_remote, scene);
	csay("dstchg done us=%llu ret=%d", cs_now(), (int)result);
	return result;
}

static void
log_scene_focused(const char *tag, id self, id scene_identity, id completion)
{
	char identity[88];
	char block[48];

	focus_context_summary(scene_identity, identity, sizeof(identity));
	object_brief(completion, block, sizeof(block));
	csay("%s us=%llu self=%p focus=%s completion=%s", tag, cs_now(), (void *)self,
	    identity, block);
}

static void (*rkb_scene_focused_original)(id, SEL, id, id);

static void
cs_rkb_scene_focused(id self, SEL selector, id scene_identity, id completion)
{
	log_scene_focused("rkbfocusq", self, scene_identity, completion);
	rkb_scene_focused_original(self, selector, scene_identity, completion);
}

static void (*client_scene_focused_original)(id, SEL, id, id);

static void
cs_client_scene_focused(id self, SEL selector, id scene_identity, id completion)
{
	log_scene_focused("clifocusq", self, scene_identity, completion);
	client_scene_focused_original(self, selector, scene_identity, completion);
}

static id (*focus_context_window_original)(id, SEL, id, id);

static id
cs_focus_context_window(id self, SEL selector, id scene_identity, id window)
{
	char identity[88];
	char window_text[56];
	char result_text[56];
	id result;

	scene_identity_summary(scene_identity, identity, sizeof(identity));
	object_brief(window, window_text, sizeof(window_text));
	csay("fcwin us=%llu self=%p sid=%s win=%s", cs_now(), (void *)self,
	    identity, window_text);
	result = focus_context_window_original(self, selector, scene_identity, window);
	object_brief(result, result_text, sizeof(result_text));
	csay("fcwin done us=%llu ret=%s", cs_now(), result_text);
	return result;
}

static id (*focus_context_id_original)(id, SEL, id, unsigned int);

static id
cs_focus_context_id(id self, SEL selector, id scene_identity, unsigned int context_id)
{
	char identity[88];
	char result_text[56];
	id result;

	scene_identity_summary(scene_identity, identity, sizeof(identity));
	csay("fcctx us=%llu self=%p sid=%s ctxid=%x", cs_now(), (void *)self,
	    identity, context_id);
	result = focus_context_id_original(self, selector, scene_identity, context_id);
	object_brief(result, result_text, sizeof(result_text));
	csay("fcctx done us=%llu ret=%s", cs_now(), result_text);
	return result;
}

static void (*set_waiting_original)(id, SEL, id);

static void
cs_set_waiting(id self, SEL selector, id waiting)
{
	char brief[64];

	object_brief(waiting, brief, sizeof(brief));
	csay("waitset us=%llu self=%p arg=%s", cs_now(), (void *)self, brief);
	set_waiting_original(self, selector, waiting);
}

static BOOL (*clear_waiting_original)(id, SEL);

static BOOL
cs_clear_waiting(id self, SEL selector)
{
	BOOL result;

	csay("waitclear us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	result = clear_waiting_original(self, selector);
	csay("waitclear done us=%llu ret=%d", cs_now(), (int)result);
	return result;
}

static void (*load_local_keyboard_original)(id, SEL, id);

static void
cs_load_local_keyboard(id self, SEL selector, id host)
{
	char host_text[80];

	object_detail(host, host_text, sizeof(host_text));
	csay("localkbd us=%llu self=%p host=%s", cs_now(), (void *)self, host_text);
	load_local_keyboard_original(self, selector, host);
}

static void (*create_automatic_keyboard_original)(id, SEL);

static void
cs_create_automatic_keyboard(id self, SEL selector)
{
	csay("autokbd us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	create_automatic_keyboard_original(self, selector);
}

/* ---- SpringBoard: focus coordination and InputUI scene creation -------------------------------- */

static void (*sb_advisor_focus_original)(id, SEL, id, id, id);

static void
cs_sb_advisor_focus(id self, SEL selector, id advisor, id request, id change)
{
	char advisor_text[48];
	char request_text[72];
	char change_text[120];

	unsigned long long now = cs_now();

	object_brief(advisor, advisor_text, sizeof(advisor_text));
	object_detail(request, request_text, sizeof(request_text));
	focus_change_summary(change, change_text, sizeof(change_text));
	csay("sbadv us=%llu adv=%s req=%s", now, advisor_text, request_text);
	csay("sbadv_chg us=%llu %s", now, change_text);
	sb_advisor_focus_original(self, selector, advisor, request, change);
}

static void (*sb_handle_focus_original)(id, SEL, id, id, id, BOOL);

static void
cs_sb_handle_focus(id self, SEL selector, id change, id arbiter, id request, BOOL wait)
{
	char arbiter_text[48];
	char request_text[72];
	char change_text[120];

	unsigned long long now = cs_now();

	object_brief(arbiter, arbiter_text, sizeof(arbiter_text));
	object_detail(request, request_text, sizeof(request_text));
	focus_change_summary(change, change_text, sizeof(change_text));
	csay("sbhandle us=%llu arb=%s req=%s wait=%d", now, arbiter_text,
	    request_text, (int)wait);
	csay("sbhandle_chg us=%llu %s", now, change_text);
	sb_handle_focus_original(self, selector, change, arbiter, request, wait);
}

static BOOL (*sb_talk_advisor_original)(id, SEL, id);

static BOOL
cs_sb_talk_advisor(id self, SEL selector, id block)
{
	char block_text[48];
	BOOL result;

	object_brief(block, block_text, sizeof(block_text));
	csay("sbtalk us=%llu self=%p block=%s", cs_now(), (void *)self, block_text);
	result = sb_talk_advisor_original(self, selector, block);
	csay("sbtalk done us=%llu ret=%d", cs_now(), (int)result);
	return result;
}

static void (*sb_focus_context_original)(id, SEL, id);

static void
cs_sb_focus_context(id self, SEL selector, id context)
{
	char context_text[120];

	focus_context_summary(context, context_text, sizeof(context_text));
	csay("sbfocusctx us=%llu self=%p %s", cs_now(), (void *)self, context_text);
	sb_focus_context_original(self, selector, context);
}

static id (*sb_target_context_original)(id, SEL, id);

static id
cs_sb_target_context(id self, SEL selector, id context)
{
	char context_text[112];
	char result_text[72];
	id result;

	focus_context_summary(context, context_text, sizeof(context_text));
	csay("sbtargetctx us=%llu self=%p %s", cs_now(), (void *)self, context_text);
	result = sb_target_context_original(self, selector, context);
	scene_summary(result, result_text, sizeof(result_text));
	csay("sbtargetctx done us=%llu scene=%s", cs_now(), result_text);
	return result;
}

static id (*sb_target_token_original)(id, SEL, id);

static id
cs_sb_target_token(id self, SEL selector, id token)
{
	char token_text[88];
	char result_text[72];
	id result;

	object_detail(token, token_text, sizeof(token_text));
	csay("sbtargettok us=%llu self=%p token=%s", cs_now(), (void *)self, token_text);
	result = sb_target_token_original(self, selector, token);
	scene_summary(result, result_text, sizeof(result_text));
	csay("sbtargettok done us=%llu scene=%s", cs_now(), result_text);
	return result;
}

static void (*sb_create_inputui_original)(id, SEL);

static void
cs_sb_create_inputui(id self, SEL selector)
{
	csay("sbcreateiu us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	sb_create_inputui_original(self, selector);
}

static void (*sb_setup_presentation_original)(id, SEL, id, id);

static void
cs_sb_setup_presentation(id self, SEL selector, id graph, id scene)
{
	char graph_text[56];
	char scene_text[88];

	object_brief(graph, graph_text, sizeof(graph_text));
	scene_summary(scene, scene_text, sizeof(scene_text));
	csay("sbsetup us=%llu graph=%s scene=%s", cs_now(), graph_text, scene_text);
	sb_setup_presentation_original(self, selector, graph, scene);
}

static void (*sb_update_presenter_original)(id, SEL, id, unsigned int);

static void
cs_sb_update_presenter(id self, SEL selector, id scene, unsigned int context_id)
{
	char scene_text[96];

	scene_summary(scene, scene_text, sizeof(scene_text));
	csay("sbupdate us=%llu scene=%s ctxid=%x", cs_now(), scene_text, context_id);
	sb_update_presenter_original(self, selector, scene, context_id);
}

static void
log_activate_scene(const char *tag, id identity, id handle, id options, id completion)
{
	char identity_text[88];
	char handle_text[56];
	char options_text[56];
	char completion_text[40];

	unsigned long long now = cs_now();

	identity_summary(identity, identity_text, sizeof(identity_text));
	object_brief(handle, handle_text, sizeof(handle_text));
	object_brief(options, options_text, sizeof(options_text));
	object_brief(completion, completion_text, sizeof(completion_text));
	csay("%s us=%llu ident=%s", tag, now, identity_text);
	csay("%s_args us=%llu handle=%s options=%s completion=%s", tag, now,
	    handle_text, options_text, completion_text);
}

static void (*sb_activate_coordinator_original)(id, SEL, id, id, id, id);

static void
cs_sb_activate_coordinator(id self, SEL selector, id identity, id handle, id options, id completion)
{
	log_activate_scene("sbactcoord", identity, handle, options, completion);
	sb_activate_coordinator_original(self, selector, identity, handle, options, completion);
}

static void (*sb_activate_controller_original)(id, SEL, id, id, id, id);

static void
cs_sb_activate_controller(id self, SEL selector, id identity, id handle, id options, id completion)
{
	log_activate_scene("sbactctrl", identity, handle, options, completion);
	sb_activate_controller_original(self, selector, identity, handle, options, completion);
}

static id (*sb_present_scene_original)(id, SEL, id, id);

static id
cs_sb_present_scene(id self, SEL selector, id scene, id builder)
{
	char scene_text[88];
	char builder_text[48];
	char result_text[64];
	id result;

	scene_summary(scene, scene_text, sizeof(scene_text));
	object_brief(builder, builder_text, sizeof(builder_text));
	csay("sbpresent us=%llu scene=%s builder=%s", cs_now(), scene_text, builder_text);
	result = sb_present_scene_original(self, selector, scene, builder);
	object_brief(result, result_text, sizeof(result_text));
	csay("sbpresent done us=%llu ret=%s", cs_now(), result_text);
	return result;
}

static void (*sb_add_binder_original)(id, SEL, id);

static void
cs_sb_add_binder(id self, SEL selector, id scene)
{
	char scene_text[96];

	scene_summary(scene, scene_text, sizeof(scene_text));
	csay("sbbind us=%llu self=%p scene=%s", cs_now(), (void *)self, scene_text);
	sb_add_binder_original(self, selector, scene);
}

/* ---- KeyboardArbiter service, inside SpringBoard ------------------------------------------------- */

static BOOL (*ka_accept_original)(id, SEL, id, id);

static BOOL
cs_ka_accept(id self, SEL selector, id listener, id connection)
{
	char listener_text[48];
	char connection_text[56];
	BOOL result;

	object_brief(listener, listener_text, sizeof(listener_text));
	object_brief(connection, connection_text, sizeof(connection_text));
	csay("kaaccept us=%llu listener=%s conn=%s", cs_now(), listener_text, connection_text);
	result = ka_accept_original(self, selector, listener, connection);
	csay("kaaccept done us=%llu ret=%d", cs_now(), (int)result);
	return result;
}

static void (*ka_new_client_original)(id, SEL, id, id, id);

static void
cs_ka_new_client(id self, SEL selector, id client, id expected_state, id connected)
{
	char client_text[80];
	char state_text[56];
	char block_text[40];

	object_detail(client, client_text, sizeof(client_text));
	object_brief(expected_state, state_text, sizeof(state_text));
	object_brief(connected, block_text, sizeof(block_text));
	csay("kanewclient us=%llu client=%s state=%s onconn=%s", cs_now(),
	    client_text, state_text, block_text);
	ka_new_client_original(self, selector, client, expected_state, connected);
}

static void (*ka_request_focus_original)(id, SEL, id, BOOL);

static void
cs_ka_request_focus(id self, SEL selector, id handler, BOOL steal)
{
	char handler_text[104];

	object_detail(handler, handler_text, sizeof(handler_text));
	csay("kareqfocus us=%llu handler=%s steal=%d", cs_now(), handler_text, (int)steal);
	ka_request_focus_original(self, selector, handler, steal);
}

static void (*ka_reevaluate_original)(id, SEL, BOOL);

static void
cs_ka_reevaluate(id self, SEL selector, BOOL steal)
{
	csay("kareeval us=%llu self=%p steal=%d", cs_now(), (void *)self, (int)steal);
	ka_reevaluate_original(self, selector, steal);
}

static void (*ka_focus_did_change_original)(id, SEL, int, id);

static void
cs_ka_focus_did_change(id self, SEL selector, int pid, id scene_identity)
{
	char identity[96];

	scene_identity_summary(scene_identity, identity, sizeof(identity));
	csay("kafocusdid us=%llu pid=%d sid=%s", cs_now(), pid, identity);
	ka_focus_did_change_original(self, selector, pid, scene_identity);
}

static void (*ka_activate_clients_original)(id, SEL);

static void
cs_ka_activate_clients(id self, SEL selector)
{
	csay("kaactivate us=%llu self=%p/%s", cs_now(), (void *)self, object_class(self));
	ka_activate_clients_original(self, selector);
}

static void (*ka_apply_focus_original)(id, SEL, id, id);

static void
cs_ka_apply_focus(id self, SEL selector, id change, id request)
{
	char change_text[112];
	char request_text[72];

	unsigned long long now = cs_now();

	focus_change_summary(change, change_text, sizeof(change_text));
	object_detail(request, request_text, sizeof(request_text));
	csay("kaapply us=%llu %s", now, change_text);
	csay("kaapply_req us=%llu %s", now, request_text);
	ka_apply_focus_original(self, selector, change, request);
}

/* ---- InputUI: scene/session activation ----------------------------------------------------------- */

static void
log_prepare_session(const char *tag, id self, id service, id session, id options)
{
	char service_text[56];
	char session_text[64];
	char options_text[56];

	object_brief(service, service_text, sizeof(service_text));
	object_brief(session, session_text, sizeof(session_text));
	object_brief(options, options_text, sizeof(options_text));
	csay("%s us=%llu self=%p service=%s session=%s options=%s", tag, cs_now(),
	    (void *)self, service_text, session_text, options_text);
}

static void (*iu_prepare_app_original)(id, SEL, id, id, id);

static void
cs_iu_prepare_app(id self, SEL selector, id service, id session, id options)
{
	log_prepare_session("iuprepapp", self, service, session, options);
	iu_prepare_app_original(self, selector, service, session, options);
}

static void (*iu_prepare_coordinator_original)(id, SEL, id, id, id);

static void
cs_iu_prepare_coordinator(id self, SEL selector, id service, id session, id options)
{
	log_prepare_session("iuprepco", self, service, session, options);
	iu_prepare_coordinator_original(self, selector, service, session, options);
}

static id (*iu_scene_configuration_original)(id, SEL, id, id, id);

static id
cs_iu_scene_configuration(id self, SEL selector, id application, id scene_session, id options)
{
	char application_text[48];
	char session_text[64];
	char options_text[56];
	char result_text[72];
	id result;

	object_brief(application, application_text, sizeof(application_text));
	object_detail(scene_session, session_text, sizeof(session_text));
	object_brief(options, options_text, sizeof(options_text));
	csay("iuconfig us=%llu app=%s session=%s options=%s", cs_now(),
	    application_text, session_text, options_text);
	result = iu_scene_configuration_original(self, selector, application, scene_session, options);
	object_detail(result, result_text, sizeof(result_text));
	csay("iuconfig done us=%llu ret=%s", cs_now(), result_text);
	return result;
}

static void (*scene_connect_original)(id, SEL, id, id, id);

static void
cs_scene_connect(id self, SEL selector, id scene, id session, id options)
{
	char scene_text[72];
	char session_text[64];
	char options_text[48];

	scene_summary(scene, scene_text, sizeof(scene_text));
	object_brief(session, session_text, sizeof(session_text));
	object_brief(options, options_text, sizeof(options_text));
	csay("scene us=%llu self=%p scene=%s session=%s options=%s", cs_now(),
	    (void *)self, scene_text, session_text, options_text);
	scene_connect_original(self, selector, scene, session, options);
	csay("scene done us=%llu self=%p", cs_now(), (void *)self);
}

static void (*session_begin_original)(id, SEL, id, id, id);

static void
cs_session_begin(id self, SEL selector, id service, id session, id options)
{
	char service_text[56];
	char session_text[72];
	char options_text[48];

	object_brief(service, service_text, sizeof(service_text));
	object_detail(session, session_text, sizeof(session_text));
	object_brief(options, options_text, sizeof(options_text));
	csay("session us=%llu self=%p service=%s session=%s options=%s", cs_now(),
	    (void *)self, service_text, session_text, options_text);
	session_begin_original(self, selector, service, session, options);
	csay("session done us=%llu self=%p", cs_now(), (void *)self);
}

/* ---- target table ---------------------------------------------------------------------------------
 * Initializer order: processes, address kind, class-method flag, image, class, selector, encoding,
 * unslid vmaddr, fingerprint hex, replacement, original storage, tag, state. */

static struct hook_target cs_targets[] = {
	{
		PROCESS_TOUCH, ADDRESS_CACHE, 0, "UIKitCore",
		"UIApplication", "_handleHIDEvent:", "v24@0:8^{__IOHIDEvent=}16",
		0x18a7332e0UL, "7f2303d5ff0301d1f65701a9f44f02a9fd7b03a9fdc30091f30302aaf40300aa",
		(IMP)cs_handle_hid, (IMP *)&hid_original, "hid", 0,
	},
	{
		PROCESS_TOUCH, ADDRESS_CACHE, 0, "UIKitCore",
		"UIApplication", "sendEvent:", "v24@0:8@16",
		0x18921a8d0UL, "7f2303d5ffc305d1fc6f11a9fa6712a9f85f13a9f65714a9f44f15a9fd7b16a9",
		(IMP)cs_app_send_event, (IMP *)&app_send_original, "appse", 0,
	},
	{
		PROCESS_TOUCH, ADDRESS_CACHE, 0, "UIKitCore",
		"UIWindow", "sendEvent:", "v24@0:8@16",
		0x189205bbcUL, "7f2303d5ef3bb66ded33016deb2b026de923036dfc6f04a9fa6705a9f85f06a9",
		(IMP)cs_window_send_event, (IMP *)&window_send_original, "winse", 0,
	},
	{
		PROCESS_TOUCH, ADDRESS_CACHE, 0, "UIKitCore",
		"UIWindow", "_sendTouchesForEvent:", "v24@0:8@16",
		0x1892216dcUL, "7f2303d5fc6fbaa9fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_send_touches, (IMP *)&touches_original, "touch", 0,
	},
	{
		PROCESS_TOUCH, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIResponderChainFixerUpper", "deliverTouchesEvent:toResponder:", "v32@0:8@16@24",
		0x18a648e60UL, "7f2303d5ff4301d1f85f01a9f65702a9f44f03a9fd7b04a9fd030191f30303aa",
		(IMP)cs_deliver_touches, (IMP *)&deliver_original, "deliver", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIRemoteKeyboardsEventObserver", "_trackTouch:", "v24@0:8@16",
		0x1896de44cUL, "7f2303d5ff4301d1f85f01a9f65702a9f44f03a9fd7b04a9fd030191e20700f9",
		(IMP)cs_track_touch, (IMP *)&track_touch_original, "kbdobs", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_CACHE, 0, "UIKitCore",
		"UIKeyboardImpl", "performHitTestForTouchEvent:executionContextPassingNSNumber:", "v32@0:8@16@24",
		0x18a5277f0UL, "7f2303d5ff0301d1f65701a9f44f02a9fd7b03a9fdc30091f30303aaf40302aa",
		(IMP)cs_keyboard_hit, (IMP *)&keyboard_hit_original, "kbdhit", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_CACHE, 0, "TextInputUI",
		"TUIKeyplaneView", "setState:forKey:", "v28@0:8i16@20",
		0x1907b6aa8UL, "7f2303d5fc6fbaa9fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_key_state, (IMP *)&key_state_original, "tuistate", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 1, "UIKitCore",
		"_UIRemoteKeyboards", "enabled", "B16@0:8",
		0x18918ddccUL, "7f2303d5f44fbea9fd7b01a9fd43009153dd31b073e22f91a10c33d021203991",
		(IMP)cs_remote_enabled, (IMP *)&remote_enabled_original, "arbena", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 1, "UIKitCore",
		"_UIRemoteKeyboards", "createArbiterConnection", "@16@0:8",
		0x1893566b4UL, "7f2303d5f44fbea9fd7b01a9fd430091f72e8c94f40300aa684e2eb0009d42f9",
		(IMP)cs_create_arbiter, (IMP *)&create_arbiter_original, "arbcreate", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIRemoteKeyboards", "startConnection", "v16@0:8",
		0x1893568acUL, "7f2303d5ff4304d1e9230a6dfc6f0ba9fa670ca9f85f0da9f6570ea9f44f0fa9",
		(IMP)cs_start_connection, (IMP *)&start_connection_original, "arbstart", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIRemoteKeyboards", "checkConnection", "v16@0:8",
		0x18923f450UL, "7f2303d5f657bda9f44f01a9fd7b02a9fd830091f30300aa6e6d8c94fd031daa",
		(IMP)cs_check_connection, (IMP *)&check_connection_original, "arbcheck", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIRemoteKeyboards", "queue_failedConnection:", "v24@0:8@16",
		0x18a57509cUL, "7f2303d5ffc301d1f85f03a9f65704a9f44f05a9fd7b06a9fd830191f30302aa",
		(IMP)cs_rkb_queue_failed, (IMP *)&rkb_queue_failed_original, "rkbqfail", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClient", "queue_failedConnection:", "v24@0:8@16",
		0x18a119884UL, "7f2303d5ff0302d1f85f04a9f65705a9f44f06a9fd7b07a9fdc30191f30302aa",
		(IMP)cs_client_queue_failed, (IMP *)&client_queue_failed_original, "cliqfail", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClient", "didFailArbiterConnection", "v16@0:8",
		0x18a119ae8UL, "7f2303d5f44fbea9fd7b01a9fd430091f30300aae81e2ed0007941f96f0edc94",
		(IMP)cs_client_did_fail, (IMP *)&client_did_fail_original, "clifail", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClientInputDestination", "didFailArbiterConnection", "v16@0:8",
		0x18ac2782cUL, "7f2303d5ffc300d1f44f01a9fd7b02a9fd830091f30300aac8cd2dd008d142f9",
		(IMP)cs_destination_did_fail, (IMP *)&destination_did_fail_original, "dstfail", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClient", "configureArbiterCommunication:", "v24@0:8@16",
		0x18a118eb4UL, "7f2303d5ff0301d1f65701a9f44f02a9fd7b03a9fdc30091f30302aa56e02df0",
		(IMP)cs_client_configure, (IMP *)&client_configure_original, "cliconf", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClientInputDestination", "configureArbiterCommunication:", "v24@0:8@16",
		0x18ac276ccUL, "7f2303d5ffc301d1f85f03a9f65704a9f44f05a9fd7b06a9fd830191f40302aa",
		(IMP)cs_destination_configure, (IMP *)&destination_configure_original, "dstconf", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClientInputDestination", "inputDestinationDidChange:withIAVHeight:isIAVRelevant:notifyRemote:forScene:", "B44@0:8B16d20B28B32@36",
		0x18ac292a8UL, "7f2303d5ff4303d1e923066dfc6f07a9fa6708a9f85f09a9f6570aa9f44f0ba9",
		(IMP)cs_input_destination_changed, (IMP *)&input_destination_changed_original, "dstchg", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIRemoteKeyboards", "queue_sceneBecameFocused:withCompletion:", "v32@0:8@16@?24",
		0x1897d07f4UL, "7f2303d5ffc301d1f65704a9f44f05a9fd7b06a9fd830191f40303aaf30302aa",
		(IMP)cs_rkb_scene_focused, (IMP *)&rkb_scene_focused_original, "rkbfocusq", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"_UIKeyboardArbiterClient", "queue_sceneBecameFocused:withCompletion:", "v32@0:8@16@?24",
		0x18a11abb0UL, "7f2303d5ffc300d1f44f01a9fd7b02a9fd830091f30303aa420bdc94f1fdc897",
		(IMP)cs_client_scene_focused, (IMP *)&client_scene_focused_original, "clifocusq", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 1, "UIKitCore",
		"UIKBArbiterClientFocusContext", "focusContextForSceneIdentity:window:", "@32@0:8@16@24",
		0x189357270UL, "7f2303d5f85fbca9f65701a9f44f02a9fd7b03a9fdc30091f30303aaf50302aa",
		(IMP)cs_focus_context_window, (IMP *)&focus_context_window_original, "fcwin", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 1, "UIKitCore",
		"UIKBArbiterClientFocusContext", "focusContextForSceneIdentity:contextID:", "@28@0:8@16I24",
		0x18a89c694UL, "7f2303d5f657bda9f44f01a9fd7b02a9fd830091f30303aaf40302aac8e22db0",
		(IMP)cs_focus_context_id, (IMP *)&focus_context_id_original, "fcctx", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"UIKeyboardSceneDelegate", "setWaitingForInputUI:", "v24@0:8@16",
		0x18a1bdff0UL, "7f2303d5f44fbea9fd7b01a9fd430091f30302aaf40300aa327ed994808240f9",
		(IMP)cs_set_waiting, (IMP *)&set_waiting_original, "waitset", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"UIKeyboardSceneDelegate", "clearWaitingForInputUIIfNeeded", "B16@0:8",
		0x1891ee250UL, "7f2303d5f44fbea9fd7b01a9fd430091138040f9730000b41f8000f931bd1895",
		(IMP)cs_clear_waiting, (IMP *)&clear_waiting_original, "waitclear", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"UIKeyboardSceneDelegate", "loadLocalKeyboardForHost:", "v24@0:8@16",
		0x18a1be594UL, "7f2303d5f657bda9f44f01a9fd7b02a9fd830091f40302aaf30300aa28008052",
		(IMP)cs_load_local_keyboard, (IMP *)&load_local_keyboard_original, "localkbd", 0,
	},
	{
		PROCESS_PREFERENCES, ADDRESS_CACHE, 0, "UIKitCore",
		"UIKeyboardSceneDelegate", "createAutomaticKeyboardIfNeeded", "v16@0:8",
		0x18a1bd334UL, "7f2303d5ff0301d1f65701a9f44f02a9fd7b03a9fdc30091f30300aa765b3190",
		(IMP)cs_create_automatic_keyboard, (IMP *)&create_automatic_keyboard_original, "autokbd", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBKeyboardFocusCoordinator", "keyboardArbiterAdvisor:request:sceneFocusChange:", "v40@0:8@16@24@32",
		0x2242bd610UL, "7f2303d5ff4303d1fa6708a9f85f09a9f6570aa9f44f0ba9fd7b0ca9fd030391",
		(IMP)cs_sb_advisor_focus, (IMP *)&sb_advisor_focus_original, "sbadv", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBKeyboardFocusCoordinator", "_handleFocusSceneChange:fromArbiter:request:waitForSecretSceneHost:", "v44@0:8@16@24@32B40",
		0x224c35228UL, "7f2303d5ffc303d1fc6f09a9fa670aa9f85f0ba9f6570ca9f44f0da9fd7b0ea9",
		(IMP)cs_sb_handle_focus, (IMP *)&sb_handle_focus_original, "sbhandle", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBKeyboardFocusCoordinator", "_talkToKeyboardArbiterAdvisor:", "B24@0:8@?16",
		0x224c344c8UL, "7f2303d5f657bda9f44f01a9fd7b02a9fd830091f30302aaf40300aa839f5b94",
		(IMP)cs_sb_talk_advisor, (IMP *)&sb_talk_advisor_original, "sbtalk", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBInputUISceneController", "focusContextDidChange:", "v24@0:8@16",
		0x2242c43acUL, "7f2303d5ff4301d1f44f03a9fd7b04a9fd030191f30302aaf40300aaca5f8194",
		(IMP)cs_sb_focus_context, (IMP *)&sb_focus_context_original, "sbfocusctx", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBInputUISceneController", "_targetSceneForKeyboardFocusContext:", "@24@0:8@16",
		0x2244de548UL, "7f2303d5ff4302d1f65706a9f44f07a9fd7b08a9fd030291f30302aaf50300aa",
		(IMP)cs_sb_target_context, (IMP *)&sb_target_context_original, "sbtargetctx", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBInputUISceneController", "_targetSceneForFocusedSceneTokenString:", "@24@0:8@16",
		0x2244de77cUL, "7f2303d5ffc305d1e923106dfc6f11a9fa6712a9f85f13a9f65714a9f44f15a9",
		(IMP)cs_sb_target_token, (IMP *)&sb_target_token_original, "sbtargettok", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBInputUISceneController", "_createInputUIScene", "v16@0:8",
		0x2244ddee0UL, "7f2303d5ff4301d1f85f01a9f65702a9f44f03a9fd7b04a9fd030191f30300aa",
		(IMP)cs_sb_create_inputui, (IMP *)&sb_create_inputui_original, "sbcreateiu", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBInputUISceneController", "_setupDefaultPresentationForTargetHostingGraph:targetScene:", "v32@0:8@16@24",
		0x2244dedb8UL, "7f2303d5ff8305d1fc6f10a9fa6711a9f85f12a9f65713a9f44f14a9fd7b15a9",
		(IMP)cs_sb_setup_presentation, (IMP *)&sb_setup_presentation_original, "sbsetup", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBInputUISceneController", "_updateDefaultPresenterForTargetScene:contextID:", "v28@0:8@16I24",
		0x2244debb4UL, "7f2303d5ff0302d1f85f04a9f65705a9f44f06a9fd7b07a9fdc30191f50303aa",
		(IMP)cs_sb_update_presenter, (IMP *)&sb_update_presenter_original, "sbupdate", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBSystemUIScenesCoordinator", "activateSceneForProcessIdentity:withHandle:options:completion:", "v48@0:8@16@24@32@?40",
		0x224968898UL, "7f2303d5ff4301d1f85f01a9f65702a9f44f03a9fd7b04a9fd030191f50305aa",
		(IMP)cs_sb_activate_coordinator, (IMP *)&sb_activate_coordinator_original, "sbactcoord", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBSystemUISceneController", "activateSceneForProcessIdentity:withHandle:options:completion:", "v48@0:8@16@24@32@?40",
		0x224bd5598UL, "7f2303d5fc6fbaa9fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_sb_activate_controller, (IMP *)&sb_activate_controller_original, "sbactctrl", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBSystemUISceneDefaultPresenter", "presentScene:viewControllerBuilderBlock:", "@32@0:8@16@?24",
		0x2245f6160UL, "7f2303d5ff4302d1fc6f03a9fa6704a9f85f05a9f65706a9f44f07a9fd7b08a9",
		(IMP)cs_sb_present_scene, (IMP *)&sb_present_scene_original, "sbpresent", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_CACHE, 0, "SpringBoard",
		"SBSystemUISceneDefaultPresenter", "_addSceneToPresentationBinder:", "v24@0:8@16",
		0x2245f5ab0UL, "7f2303d5ffc301d1fa6702a9f85f03a9f65704a9f44f05a9fd7b06a9fd830191",
		(IMP)cs_sb_add_binder, (IMP *)&sb_add_binder_original, "sbbind", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "listener:shouldAcceptNewConnection:", "B32@0:8@16@24",
		0x25e0ff3a0UL, "7f2303d5e923b96dfc6f01a9fa6702a9f85f03a9f65704a9f44f05a9fd7b06a9",
		(IMP)cs_ka_accept, (IMP *)&ka_accept_original, "kaaccept", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "newClientConnected:withExpectedState:onConnected:", "v40@0:8@16@24@?32",
		0x25e10258cUL, "7f2303d5ff8301d1fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_ka_new_client, (IMP *)&ka_new_client_original, "kanewclient", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "handlerRequestedFocus:shouldStealKeyboard:", "v28@0:8@16B24",
		0x25e100dacUL, "7f2303d5fc6fbaa9fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_ka_request_focus, (IMP *)&ka_request_focus_original, "kareqfocus", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "reevaluateFocusedSceneIdentityForKeyboardFocusStealingKeyboardOnSuccess:", "v20@0:8B16",
		0x25e1037b0UL, "7f2303d5fc6fbaa9fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_ka_reevaluate, (IMP *)&ka_reevaluate_original, "kareeval", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "keyboardFocusDidChangeWithoutAdvisorInputToPid:sceneIdentity:", "v28@0:8i16@20",
		0x25e112890UL, "7f2303d5fc6fbaa9fa6701a9f85f02a9f65703a9f44f04a9fd7b05a9fd430191",
		(IMP)cs_ka_focus_did_change, (IMP *)&ka_focus_did_change_original, "kafocusdid", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "activateClients", "v16@0:8",
		0x25e1111a8UL, "7f2303d5ff8304d1fc6f0da9f85f0ea9f6570fa9f44f10a9fd7b11a9fd430491",
		(IMP)cs_ka_activate_clients, (IMP *)&ka_activate_clients_original, "kaactivate", 0,
	},
	{
		PROCESS_SPRINGBOARD, ADDRESS_KBARBITER, 0, "KeyboardArbiter",
		"_UIKeyboardArbiter", "applySceneFocusChange:forRequest:", "v32@0:8@16@24",
		0x25e101644UL, "7f2303d5ffc301d1f65704a9f44f05a9fd7b06a9fd830191f40303aaf30302aa",
		(IMP)cs_ka_apply_focus, (IMP *)&ka_apply_focus_original, "kaapply", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_INPUTUI, 0, "InputUI",
		"InputUIApp", "inputSystemService:prepareForInputSession:options:", NULL,
		0x100003064UL, "7f2303d5ff0301d1f65701a9f44f02a9fd7b03a9fdc30091e40700f9e00304aa",
		(IMP)cs_iu_prepare_app, (IMP *)&iu_prepare_app_original, "iuprepapp", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_INPUTUI, 0, "InputUI",
		"IUISessionCoordinator", "inputSystemService:prepareForInputSession:options:", NULL,
		0x100004940UL, "c0035fd6",
		(IMP)cs_iu_prepare_coordinator, (IMP *)&iu_prepare_coordinator_original, "iuprepco", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_INPUTUI, 0, "InputUI",
		"InputUIAppDelegate", "application:configurationForConnectingSceneSession:options:", NULL,
		0x1000045d4UL, "7f2303d5f657bda9f44f01a9fd7b02a9fd830091f30303aae800009014a541f9",
		(IMP)cs_iu_scene_configuration, (IMP *)&iu_scene_configuration_original, "iuconfig", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_INPUTUI, 0, "InputUI",
		"InputUISceneDelegate", "scene:willConnectToSession:options:", NULL,
		0x10000a76cUL, "7f2303d5ff0302d1e923026dfa6703a9f85f04a9f65705a9f44f06a9fd7b07a9",
		(IMP)cs_scene_connect, (IMP *)&scene_connect_original, "scene", 0,
	},
	{
		PROCESS_INPUTUI, ADDRESS_INPUTUI, 0, "InputUI",
		"IUISessionCoordinator", "inputSystemService:inputSessionDidBegin:options:", NULL,
		0x10000650cUL, "7f2303d5ff0305d1e9230d6dfc6f0ea9fa670fa9f85f10a9f65711a9f44f12a9",
		(IMP)cs_session_begin, (IMP *)&session_begin_original, "session", 0,
	},
};
