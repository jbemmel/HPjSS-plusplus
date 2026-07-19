# see http://www.thinkwiki.org/wiki/Intel_Core_Duo_(Yonah) for T2500
# -pipe -O2 -march=prescott -fomit-frame-pointer
#
# -funroll-all-loops completely unrolls loops X times

default:
	g++ -O9 -DCYGWIN -I../include -I../src -ffast-math -march=prescott -ftree-vectorize -falign-loops -msse2 TestParserPerformance.cpp -o TestParser -L ../build/optimize/ -lHPjSS++

profile:
	g++ -pg -O9 -DCYGWIN -I../include -I../src -ffast-math -march=prescott -ftree-vectorize -falign-loops -msse2 TestParserPerformance.cpp -o TestParserProf -L ../build/profile/ -lHPjSS++

debug:
	g++ -g -O -DCYGWIN -I../include -I../src -ffast-math -march=prescott -fomit-frame-pointer -ftree-vectorize -falign-loops -msse2 -mfpmath=sse TestParser.cpp -o TestParserDebug -L ../build/debug/ -lHPjSS++

asm:
	g++ -DCYGWIN -I../include -I../src -O9 -ffast-math -march=prescott -fomit-frame-pointer -ftree-vectorize -falign-loops -msse2 TestParserPerformance.cpp -S

