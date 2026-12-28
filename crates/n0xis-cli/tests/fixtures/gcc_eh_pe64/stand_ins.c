// What catcher.cpp asks of the C++ runtime, so that the image needs none.
void *_ZTIi, *_ZTIc;
int __gxx_personality_seh0(void) { return 0; }
void *__cxa_begin_catch(void *object) { return object; }
void __cxa_end_catch(void) {}
void _Unwind_Resume(void *object) { (void)object; __builtin_trap(); }
