/* c2force scope numbers (docs/c2/c2force.md "Scope numbers in frame element names"): a block local's listing name
 * carries its scope number (_a$NNN) */
int sink(int *p);

int blk(int n)
{
    int s = 0;
    {
        int a[4];
        a[0] = n; a[1] = n + 1; a[2] = n * 3; a[3] = n - 7;
        s += sink(a);
    }
    return s;
}
