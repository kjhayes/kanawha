
#define llenslib_c
#define LUA_LIB

#include "lprefix.h"

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

#include <lens/lens.h>
#include <lens/window.h>

struct llens_window_userdata {
    struct lens_window *window;
};

static int llens_open_window(lua_State *L)
{
    struct llens_window_userdata *wud = NULL;

    wud = (struct llens_window_userdata *)lua_newuserdata(L, sizeof(*wud));
    wud->window = NULL;

    // Assign the metatable
    luaL_getmetatable(L, "LensWindow");
    lua_setmetatable(L,-2);

    wud->window = lens_open_window();
    if(wud->window == NULL) {
        luaL_error(L, "failed to open window");
    }

    struct paint_matte *matte = lens_window_matte(wud->window);
    paint_matte_fill_rgba(matte, 0x0, 0x0, 0x0, 0xFF);

    return 1;
}

static int llens_window_destroy(lua_State *L)
{
    struct llens_window_userdata *wud;
    wud = (struct llens_window_userdata *)luaL_checkudata(L, 1, "LensWindow");
    if(wud->window != NULL) {
        lens_close_window(wud->window);
        wud->window = NULL;
    }
    return 0;
}

static int llens_window_tostring(lua_State *L)
{
    struct llens_window_userdata *wud;
    wud = (struct llens_window_userdata *)luaL_checkudata(L, 1, "LensWindow");
    lua_pushstring(L, "LensWindow");
    return 1;
}

static int llens_window_clear(lua_State *L)
{
    struct llens_window_userdata *wud;
    wud = (struct llens_window_userdata *)luaL_checkudata(L, 1, "LensWindow");

    int r = (int)luaL_checkinteger(L, 2);
    int g = (int)luaL_checkinteger(L, 3);
    int b = (int)luaL_checkinteger(L, 4);

    struct paint_matte *matte = lens_window_matte(wud->window);
    paint_matte_fill_rgba(matte, r, g, b, 0xFF);

    return 0;
}

static const luaL_Reg llens_window_methods[] =
{
    {"clear",       llens_window_clear},
    {"__gc",        llens_window_destroy},
    {"__tostring",  llens_window_tostring},
    {NULL, NULL}
};

static const luaL_Reg llenslib[] =
{
    {"open_window", llens_open_window},
    {NULL, NULL}
};

LUAMOD_API int luaopen_lens(lua_State *L)
{
    int res;
    res = lens_init();
    if(res) {
        luaL_error(L, "failed to initialize lens library");
    }

    // Set up the "window" object meta table
    luaL_newmetatable(L, "LensWindow");
    lua_pushvalue(L, -1);
    lua_setfield(L, -2, "__index");
    luaL_setfuncs(L, llens_window_methods, 0);

    // Register the library
    luaL_newlib(L, llenslib);
    return 1;
}
