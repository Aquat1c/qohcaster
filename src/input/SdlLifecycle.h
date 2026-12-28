#pragma once

#include <cstdint>

#include "input/InputWorkers.h"

namespace qinput {

enum class SdlBootstrapResult {
    NotRequired = 0,
    Ready = 1,
    UnavailableBackend = 2,
    ForeignOwner = 3,
};

void sdlApplyDefaultControllerHints();
bool sdlMappingMatchesCandidateGuid(const char* mapping,
                                    uint32_t mappingLength,
                                    const char* candidateGuid);

SdlBootstrapResult sdlBootstrapOnMainThread();

void sdlTeardownOnMainThread();

void sdlPreloadRuntime();

void sdlWarmupAsync();
void sdlWaitForWarmup();
void sdlReleaseForLaunch();

IControllerBackend* createControllerBackend(void* focusWindow);
const char* controllerBackendName();

bool standardizedBackendAvailable();

void sdlVersionText(char* out, unsigned int capacity);

}
