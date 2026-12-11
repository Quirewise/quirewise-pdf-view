cmake_minimum_required(VERSION 3.21)
project(QuirewisePdfView VERSION 0.58.0 LANGUAGES C)

# Quirewise PDF view: the application-facing handle layer over quirewise-pdf.
# It owns document lifetime, page geometry, the encryption state machine and the
# error contract; it deliberately does not render.

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CTest)

option(QUIREWISE_PDF_VIEW_BUILD_SHARED "Build as a shared library" OFF)

if(QUIREWISE_PDF_VIEW_BUILD_SHARED)
    set(QW_LIBRARY_TYPE SHARED)
else()
    set(QW_LIBRARY_TYPE STATIC)
endif()

if(NOT TARGET Quirewise::Types)
    if(QUIREWISE_TYPES_SOURCE_DIR)
        add_subdirectory("${QUIREWISE_TYPES_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/quirewise-types")
    else()
        find_package(QuirewiseTypes CONFIG REQUIRED)
    endif()
endif()
if(NOT TARGET Quirewise::Core)
    if(QUIREWISE_CORE_SOURCE_DIR)
        add_subdirectory("${QUIREWISE_CORE_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/quirewise-core")
    else()
        find_package(QuirewiseCore CONFIG REQUIRED)
    endif()
endif()
if(NOT TARGET Quirewise::Pdf)
    if(QUIREWISE_PDF_SOURCE_DIR)
        add_subdirectory("${QUIREWISE_PDF_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/quirewise-pdf")
    else()
        find_package(QuirewisePdf CONFIG REQUIRED)
    endif()
endif()

add_library(quirewise_pdf_view ${QW_LIBRARY_TYPE}
    src/pdf_view.c)
add_library(Quirewise::PdfView ALIAS quirewise_pdf_view)
set_target_properties(quirewise_pdf_view PROPERTIES
    EXPORT_NAME PdfView
    OUTPUT_NAME quirewise_pdf_view
    POSITION_INDEPENDENT_CODE ON
    C_STANDARD 11
    C_STANDARD_REQUIRED ON)
target_link_libraries(quirewise_pdf_view
    PUBLIC Quirewise::Types Quirewise::Core Quirewise::Pdf)
target_compile_features(quirewise_pdf_view PUBLIC c_std_11)
target_include_directories(quirewise_pdf_view
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
if(MSVC)
    target_compile_options(quirewise_pdf_view PRIVATE /W4)
else()
    target_compile_options(quirewise_pdf_view PRIVATE -Wall -Wextra -Wpedantic
        -Wshadow -Wstrict-prototypes -Wmissing-prototypes)
endif()
if(UNIX)
    target_link_libraries(quirewise_pdf_view PUBLIC m)
endif()

install(TARGETS quirewise_pdf_view EXPORT QuirewisePdfViewTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT QuirewisePdfViewTargets
    NAMESPACE Quirewise::
    FILE QuirewisePdfViewTargets.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/QuirewisePdfView)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/QuirewisePdfViewConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewisePdfViewConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/QuirewisePdfView)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewisePdfViewConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewisePdfViewConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/QuirewisePdfViewConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/QuirewisePdfView)

if(BUILD_TESTING)
    add_executable(quirewise_pdf_view_test tests/pdf_view_test.c)
    target_compile_features(quirewise_pdf_view_test PRIVATE c_std_11)
    target_link_libraries(quirewise_pdf_view_test PRIVATE Quirewise::PdfView)
    if(MSVC)
        target_compile_options(quirewise_pdf_view_test PRIVATE /W4)
    else()
        target_compile_options(quirewise_pdf_view_test PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME quirewise_pdf_view_test COMMAND quirewise_pdf_view_test)
    set_tests_properties(quirewise_pdf_view_test PROPERTIES
        ENVIRONMENT "QW_PDF_VIEW_DATA_DIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/data/pdf")

    add_executable(quirewise_text_layer_example examples/text_layer.c)
    target_compile_features(quirewise_text_layer_example PRIVATE c_std_11)
    target_link_libraries(quirewise_text_layer_example PRIVATE Quirewise::PdfView)
    if(MSVC)
        target_compile_options(quirewise_text_layer_example PRIVATE /W4)
    else()
        target_compile_options(quirewise_text_layer_example PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME quirewise_text_layer_example
        COMMAND quirewise_text_layer_example
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/data/pdf/text-lines.pdf")

    add_executable(quirewise_pdf_view_fuzz_smoke tests/pdf_view_fuzz_smoke.c)
    target_compile_features(quirewise_pdf_view_fuzz_smoke PRIVATE c_std_11)
    target_link_libraries(quirewise_pdf_view_fuzz_smoke PRIVATE Quirewise::PdfView)
    if(MSVC)
        target_compile_options(quirewise_pdf_view_fuzz_smoke PRIVATE /W4)
    else()
        target_compile_options(quirewise_pdf_view_fuzz_smoke PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME quirewise_pdf_view_fuzz_smoke
        COMMAND quirewise_pdf_view_fuzz_smoke)
    set_tests_properties(quirewise_pdf_view_fuzz_smoke PROPERTIES
        ENVIRONMENT "QW_PDF_VIEW_DATA_DIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/data/pdf")
endif()
