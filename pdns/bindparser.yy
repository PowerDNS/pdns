%{

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <string>
#include <iostream>
#include <utility>
#include <errno.h>
#include "misc.hh"
#include "pdnsexception.hh"
#include "namespaces.hh"
#include "iputils.hh"
#define YYDEBUG 1
extern int yydebug;
#include "bindparserclasses.hh"

#define YYSTYPE char *

extern "C"
{
	int yyparse(void);
	int yylex(void);
	void yyrestart(FILE *);
	int yywrap(void);
	int yywrap(void)
	{
		return 1;
	}
}


extern int yydebug;
const char *bind_directory;
extern int linenumber;
static void yyerror(const char *str)
{
  extern char *current_filename;
  throw PDNSException("Error in bind configuration '"+string(current_filename)+"' on line "+std::to_string(linenumber)+": "+str);
}

extern FILE *yyin;
static BindParser *parent;
BindDomainInfo s_di;
uint16_t s_defaultport; /* for primaries specification */

void BindParser::parse(const string &fname)
{
	yydebug=0;
	yyin=fopen(fname.c_str(),"r");
	yyrestart(yyin);
	if(!yyin)
		throw PDNSException("Unable to open '"+fname+"': "+strerror(errno));

	linenumber=1;
	parent=this;
	extern char *current_filename;
	extern char *original_filename;

	current_filename=original_filename=(char*)fname.c_str();

	yyparse();

//	cerr<<"Need to parse "<<d_zonedomains.size()<<" zone statements"<<endl;
}

void BindParser::setDirectory(const string &dir)
{
	d_dir=dir;
	if (d_dir.back() == '/') {
		d_dir.pop_back();
	}
	bind_directory=d_dir.c_str();
}

void BindParser::addAlsoNotify(const string & host)
{
	alsoNotify.insert(host);
}

const string &BindParser::getDirectory()
{
	return d_dir;
}

const vector<BindDomainInfo>& BindParser::getDomains()
{
	return d_zonedomains;
}

void BindParser::setVerbose(bool verbose)
{
  d_verbose=verbose;
}

void BindParser::commit(BindDomainInfo DI)
{
  DI.hadFileDirective = (DI.filename != "");

  if(DI.filename[0]!='/')
    DI.filename=d_dir+"/"+DI.filename;

  if(d_verbose)
    cerr<<"Domain "<<DI.name.toStringNoDot()<<" lives in file '"<<DI.filename<<"'"<<endl;

  d_zonedomains.push_back(DI);
}

void BindParser::lexer_error(const char* msg, const char* filename, int error)
{
  std::string text;

  if (filename == nullptr) {
    extern char *current_filename;
    text = std::string("Lexer error in bind configuration '") + string(current_filename) + "' around line " + std::to_string(linenumber) + ": " + std::string(msg);
  }
  else {
    if (error < 0) {
      text = std::string(msg) + ": '" + std::string(filename) + "'";
    }
    else {
      text = std::string("File '") + std::string(filename) + "': " + std::string(msg);
      if (error != 0) {
        text.append(": ").append(strerror(error));
      }
    }
  }
  throw PDNSException(text);
}

uint16_t BindParser::parse_port(const char *txt)
{
  try {
    return pdns::checked_stoi<uint16_t>(txt);
  }
  catch (std::exception& exc) {
    lexer_error("invalid port number specification", nullptr, 0);
    return 0; // silence warning
  }
}

extern "C" {

void lexer_error(const char* msg, const char* filename, int error)
{
  BindParser::lexer_error(msg, filename, error);
}

static uint16_t parse_port(const char *txt)
{
  return BindParser::parse_port(txt);
}

}

%}

%token AWORD QUOTEDWORD OBRACE EBRACE SEMICOLON ZONETOK FILETOK OPTIONSTOK
%token DIRECTORYTOK ACLTOK LOGGINGTOK CLASSTOK TYPETOK PRIMARYTOK ALSONOTIFYTOK
%token PORTTOK

%%

root_commands:
	|
	root_commands root_command SEMICOLON
  	;

root_command: command | acl_command | global_zone_command | global_options_command
	;

commands:
	|
	commands command SEMICOLON
	;

command:
	terms
	;

global_zone_command:
	ZONETOK quotedname zone_block
	{
		s_di.name=ZoneName($2);
		free($2);
		parent->commit(s_di);
		s_di.clear();
	}
	|
	ZONETOK quotedname AWORD zone_block
	{
	        s_di.name=ZoneName($2);
		free($2);
		parent->commit(s_di);
		s_di.clear();
	}
	;


global_options_command:
	OPTIONSTOK OBRACE options_commands EBRACE
	|
	LOGGINGTOK OBRACE options_commands EBRACE
	;


acl_command:
	ACLTOK quotedname acl_block
	{
		free($2);
	}
	| 	ACLTOK filename acl_block
	;

acl_block: OBRACE acls EBRACE
	;

acls:
	|
	acl SEMICOLON acls
	;

acl:
	AWORD
	{
		free($1);
	}
	;

options_commands:
	|
	options_command SEMICOLON options_commands
	;

options_command: command | global_options_command
	;

global_options_command: options_directory_command | also_notify_command
	;

options_directory_command: DIRECTORYTOK quotedname
	{
		parent->setDirectory($2);
		free($2);
	}
	;

also_notify_command: ALSONOTIFYTOK OBRACE also_notify_list EBRACE
	;

also_notify_list:
	|
	also_notify SEMICOLON also_notify_list
	;

also_notify: AWORD
 	{
		parent->addAlsoNotify($1);
		free($1);
	}
	;
terms: /* empty */
	|
	terms term
	;

term: AWORD
	{
		free($1);
	}
	| block | quotedname
	{
		free($1);
	}
	| PORTTOK
	;
block:
	OBRACE commands EBRACE
	;

zone_block:
	OBRACE zone_commands EBRACE
	;

zone_commands:
	|
	zone_commands zone_command SEMICOLON
	;

/* commands in zone
 *   in global scope also_notify_command is used instead of zone_also_notify_command
 */
zone_command: command | global_zone_command | zone_also_notify_command
	;

/* zone commands that also are available at global scope */
global_zone_command: zone_file_command | zone_type_command | zone_primaries_command
	;

zone_primaries_command: primaries_header primaries EBRACE;

zone_also_notify_command: ALSONOTIFYTOK OBRACE zone_also_notify_list EBRACE
	;

zone_also_notify_list:
        |
        zone_also_notify SEMICOLON zone_also_notify_list
        ;

zone_also_notify: AWORD
        {
                s_di.alsoNotify.insert($1);
                free($1);
        }
        ;

primaries_header:
        PRIMARYTOK OBRACE { s_defaultport = 53; } |
        PRIMARYTOK PORTTOK AWORD OBRACE { s_defaultport = parse_port($3); };

primaries: /* empty */
	|
	primaries primary SEMICOLON
	|
	primaries primarywithport SEMICOLON
	;

primary: AWORD
	{
		s_di.primaries.push_back(ComboAddress($1, s_defaultport));
		free($1);
	}
	;

primarywithport: AWORD PORTTOK AWORD
	{
		s_di.primaries.push_back(ComboAddress($1, parse_port($3)));
		free($1);
		free($3);
	}
	;

zone_file_command:
	FILETOK quotedname
	{
		s_di.filename=$2;
		free($2);
	}
	;

zone_type_command:
TYPETOK AWORD
	{
		s_di.type=$2;
		free($2);
	}
	;


quotedname:
	QUOTEDWORD
	{
		$$=$1;
	}
	;

filename: AWORD
	{
		free($1);
	}
	;
