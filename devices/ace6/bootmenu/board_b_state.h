// SPDX-License-Identifier: MIT
// No actionable target from the stripped board shell until a genuine OS
// handoff exists. This module cannot touch storage or request a reset.
enum plq_choice { PLQ_XNU, PLQ_ANDROID, PLQ_INFO };
enum plq_feedback { PLQ_IDLE, PLQ_NO_XNU, PLQ_NO_ANDROID_A, PLQ_ABOUT };
struct plq_state { enum plq_choice choice; enum plq_feedback feedback; };
static int plq_key(struct plq_state *s, unsigned down) {
  if (down==2 || down==4) {
    s->choice=(enum plq_choice)(((unsigned)s->choice+(down==2?2:1))%3);
    s->feedback=PLQ_IDLE;
  } else if (down==1) {
    s->feedback=s->choice==PLQ_XNU?PLQ_NO_XNU:
                s->choice==PLQ_ANDROID?PLQ_NO_ANDROID_A:PLQ_ABOUT;
  } else return 0;
  return 1;
}
static const char *plq_message(enum plq_feedback f) {
  switch (f) {
    case PLQ_NO_XNU:return "Not started: no verified XNU image.";
    case PLQ_NO_ANDROID_A:return "Not started: no verified route to A.";
    case PLQ_ABOUT:return "Menu only. No OS or slot has been changed.";
    default:return "Volume: select    Power: inspect";
  }
}
