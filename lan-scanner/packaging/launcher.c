/* LAN Scanner.exe: starts the bundled Java runtime without a console window. GPLv2, see LICENSE. */
#include <windows.h>
#include <wchar.h>

#define LEN 32768

static WCHAR dir[LEN], cmd[LEN];

int APIENTRY wWinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR args, int show) {
	STARTUPINFOW si = {sizeof(si)};
	PROCESS_INFORMATION pi;
	GetModuleFileNameW(NULL, dir, LEN);
	WCHAR *slash = wcsrchr(dir, L'\\');
	if (slash) *slash = 0;
	if (_snwprintf(cmd, LEN - 1, L"\"%ls\\runtime\\bin\\javaw.exe\" -jar \"%ls\\lanscanner.jar\" %ls", dir, dir, args) < 0
			|| !CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
		MessageBoxW(NULL, L"Some files are missing. Please extract the whole zip file first, then start LAN Scanner again.",
			L"LAN Scanner", MB_OK | MB_ICONERROR);
		return 1;
	}
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return 0;
}
